"""sso-client setup and sso-client check."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from types import SimpleNamespace

import httpx
import pytest

from conftest import APP_ID, BASE, FakeOrchestrator
from sso_client import cli


def check(env_file: str = "", http: httpx.Client = None) -> None:
    cli.cmd_check(SimpleNamespace(env_file=env_file), http)


@pytest.fixture
def env(settings, monkeypatch):
    for name, value in settings.items():
        monkeypatch.setenv(name, value)


class TestCheck:
    def test_all_good(self, env, orchestrator, capsys):
        check(http=orchestrator.client())
        out = capsys.readouterr().out
        assert "FAIL" not in out
        assert f"settings: app {APP_ID}, private key loaded" in out
        assert "app key: registered, and accepted by the orchestrator" in out
        assert "All good" in out
        # The probe code was refused as a code; nobody was signed in.
        assert ("POST", "/sso/redeem") in orchestrator.requests

    def test_not_set_up(self, capsys):
        with pytest.raises(SystemExit) as exit_:
            check()
        assert exit_.value.code == 1
        assert "FAIL  settings: SSO_CLIENT_ID is not set" in capsys.readouterr().out

    def test_key_not_registered(self, settings, monkeypatch, orchestrator, other_keys, capsys):
        for name, value in {**settings, "SSO_CLIENT_PRIVATE_KEY": other_keys.private_pem}.items():
            monkeypatch.setenv(name, value)
        with pytest.raises(SystemExit):
            check(http=orchestrator.client())
        out = capsys.readouterr().out
        # The SSO shows its config to registered apps only, so this is where it shows.
        assert "FAIL  app key: the orchestrator doesn't accept this app (invalid_client)" in out
        assert "re-run `sso-client setup`" in out

    def test_reads_the_config_as_the_app(self, env, orchestrator, capsys):
        check(http=orchestrator.client())
        assert "All good" in capsys.readouterr().out
        assert ("GET", "/sso/config") in orchestrator.requests  # signed, or the fake would have said 404

    def test_an_older_sso_server_that_shows_its_config_to_anyone(self, env, orchestrator, capsys):
        orchestrator.public_discovery = True
        check(http=orchestrator.client())
        assert "All good" in capsys.readouterr().out

    def test_orchestrator_unreachable(self, env, orchestrator, capsys):
        orchestrator.down = True
        with pytest.raises(SystemExit):
            check(http=orchestrator.client())
        assert "FAIL  orchestrator: can't read" in capsys.readouterr().out

    def test_clock_off(self, env, orchestrator, capsys):
        orchestrator.date_header = format_datetime(datetime.now(timezone.utc) - timedelta(minutes=5), usegmt=True)
        with pytest.raises(SystemExit):
            check(http=orchestrator.client())
        out = capsys.readouterr().out
        assert "FAIL  clock: this server is +300s from the orchestrator" in out or "+299s" in out or "+301s" in out
        assert "NTP" in out

    def test_clock_fine(self, env, orchestrator, capsys):
        orchestrator.date_header = format_datetime(datetime.now(timezone.utc), usegmt=True)
        check(http=orchestrator.client())
        assert "ok    clock:" in capsys.readouterr().out

    def test_pinned_key_that_matches(self, env, orchestrator, orchestrator_keys, monkeypatch, capsys):
        monkeypatch.setenv("SSO_ORCHESTRATOR_PUBLIC_KEY", orchestrator_keys.public_pem)
        check(http=orchestrator.client())
        assert "pinned copy matches the orchestrator's" in capsys.readouterr().out

    def test_pinned_key_out_of_date(self, env, orchestrator, other_keys, monkeypatch, capsys):
        monkeypatch.setenv("SSO_ORCHESTRATOR_PUBLIC_KEY", other_keys.public_pem)
        with pytest.raises(SystemExit):
            check(http=orchestrator.client())
        assert "the orchestrator has a new key" in capsys.readouterr().out

    def test_reads_a_dot_env_file(self, settings, orchestrator, tmp_path, capsys):
        env_file = tmp_path / ".env"
        key = settings["SSO_CLIENT_PRIVATE_KEY"].strip().replace("\n", "\\n")
        env_file.write_text(f'SSO_CLIENT_ID={APP_ID}\nSSO_CLIENT_PRIVATE_KEY="{key}"\n'
                            f"SSO_ORCHESTRATOR_URL={BASE}\n", encoding="utf-8")
        check(str(env_file), http=orchestrator.client())
        assert "All good" in capsys.readouterr().out


class SetupServer:
    """The admin API `setup` uses, in front of the fake orchestrator."""

    def __init__(self, orchestrator_keys):
        self.orchestrator_keys = orchestrator_keys
        self.registered = []        # public keys sent
        self.projects = set()
        self.sources = []
        self.landing_url = None
        self.codes = {CODE: False}  # setup code -> used
        self.no_setup_endpoint = False   # an SSO server from before setup codes
        self.older_server = False        # setup answer without config; config open to anyone
        self.paths = []                  # (method, path, signed) of every call

    def orchestrator(self) -> FakeOrchestrator:
        return FakeOrchestrator(self.registered[-1], self.orchestrator_keys)

    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.replace("/auth_orchestrator", "", 1)
        self.paths.append((request.method, path, "authorization" in request.headers))
        if path == "/sso/setup":
            if self.no_setup_endpoint:
                return httpx.Response(404, json={"detail": "Not Found"})
            assert "authorization" not in request.headers  # no admin involved
            body = json.loads(request.content)
            if self.codes.get(body["setup_code"]) is not False:
                return httpx.Response(400, json={"detail": {"code": "invalid_setup_code",
                                                            "message": "This setup code isn't valid"}})
            self.codes[body["setup_code"]] = True
            self.registered.append(body["public_key_pem"])
            self.landing_url = body.get("landing_url") or self.landing_url
            answer = {"client_id": APP_ID, "project_name": "My App", "fingerprint": "ab:cd",
                      "landing_url": self.landing_url, "allowed_sources": ["insignai"], "orchestrator_url": BASE}
            if not self.older_server:
                answer["config"] = self.orchestrator().config()
            return httpx.Response(200, json=answer)
        if path.startswith("/sso/"):
            orchestrator = FakeOrchestrator(self.registered[-1] if self.registered else "", self.orchestrator_keys)
            orchestrator.public_discovery = self.older_server
            return orchestrator.handle(request)
        assert request.headers["authorization"] == "Bearer admin-token"
        body = json.loads(request.content) if request.content else {}
        if path == "/create_project":
            if body["client_id"] in self.projects:
                return httpx.Response(400, json={"detail": "Project already exists"})
            self.projects.add(body["client_id"])
            return httpx.Response(200, json={})
        if path == f"/projects/{APP_ID}/keys":
            self.registered.append(body["public_key_pem"])
            return httpx.Response(200, json={"fingerprint": "ab:cd"})
        if path == f"/projects/{APP_ID}/launch-settings":
            if request.method == "PUT":
                self.landing_url, self.sources = body["landing_url"], body["allowed_sources"]
            return httpx.Response(200, json={"landing_url": self.landing_url, "allowed_sources": self.sources})
        return httpx.Response(404, json={"detail": "Not Found"})


@pytest.fixture
def server(orchestrator_keys):
    return SetupServer(orchestrator_keys)


CODE = f"{APP_ID}:" + "s" * 43


def setup(server, tmp_path, *extra, base=BASE, how=("--client-id", APP_ID, "--admin-token", "admin-token")):
    args = cli.build_parser().parse_args([
        "setup", *how, "--app-url", "https://app.test", "--orchestrator", base,
        "--env-file", str(tmp_path / ".env"), "--keys-dir", str(tmp_path / "keys"), *extra,
    ])
    with httpx.Client(transport=httpx.MockTransport(server.handle)) as http:
        cli.cmd_setup(args, http)
    return (tmp_path / ".env").read_text(encoding="utf-8")


class TestSetup:
    def test_setup_then_check(self, server, tmp_path, capsys):
        (tmp_path / ".env").write_text("DATABASE_URL=keep-me\n", encoding="utf-8")
        env = setup(server, tmp_path, "--allowed-sources", "insignai, persona_ai")

        assert "DATABASE_URL=keep-me" in env
        assert f"SSO_CLIENT_ID={APP_ID}" in env
        assert "SSO_CLIENT_PRIVATE_KEY_PATH=./keys/my_app_private.pem" in env
        assert f"SSO_ORCHESTRATOR_URL={BASE}" in env
        for not_needed in ("SSO_LAUNCH_ENDPOINT", "SSO_REDEEM_ENDPOINT", "SSO_ORCHESTRATOR_PUBLIC_KEY_PATH",
                           "SSO_ALLOW_HTTP"):
            assert not_needed not in env
        assert "PRIVATE KEY" in (tmp_path / "keys" / "my_app_private.pem").read_text(encoding="utf-8")
        assert (server.landing_url, server.sources) == ("https://app.test/sso", ["insignai", "persona_ai"])
        out = capsys.readouterr().out
        assert "sso-client check" in out

        # The written .env is all an app needs.
        check(str(tmp_path / ".env"), http=server.orchestrator().client())
        assert "All good" in capsys.readouterr().out

    def test_re_running_keeps_the_key_and_the_sources(self, server, tmp_path, capsys):
        first = setup(server, tmp_path, "--allowed-sources", "insignai")
        second = setup(server, tmp_path)
        assert first == second
        assert server.registered[0] == server.registered[1]
        assert server.sources == ["insignai"]
        assert "project already registered" in capsys.readouterr().out

    def test_rotate_key(self, server, tmp_path):
        setup(server, tmp_path)
        setup(server, tmp_path, "--rotate-key")
        assert server.registered[0] != server.registered[1]

    def test_key_in_env(self, server, tmp_path, capsys):
        env = setup(server, tmp_path, "--key-in-env")
        assert 'SSO_CLIENT_PRIVATE_KEY="-----BEGIN PRIVATE KEY-----\\n' in env
        assert not (tmp_path / "keys").exists()
        check(str(tmp_path / ".env"), http=server.orchestrator().client())
        assert "All good" in capsys.readouterr().out

    def test_the_admin_way_reads_the_config_as_the_app(self, server, tmp_path):
        setup(server, tmp_path)
        sso_gets = [(m, p, signed) for m, p, signed in server.paths if p.startswith("/sso/")]
        assert sso_gets == [("GET", "/sso/config", True)]

    def test_pin_orchestrator_key(self, server, tmp_path, orchestrator_keys):
        env = setup(server, tmp_path, "--pin-orchestrator-key")
        assert "SSO_ORCHESTRATOR_PUBLIC_KEY_PATH=./keys/orchestrator_public.pem" in env
        pinned = (tmp_path / "keys" / "orchestrator_public.pem").read_text(encoding="utf-8")
        assert pinned == orchestrator_keys.public_pem

    def test_http_to_another_machine_is_refused(self, server, tmp_path, capsys):
        with pytest.raises(SystemExit) as exit_:
            setup(server, tmp_path, base="http://sso.example.com/auth_orchestrator")
        assert exit_.value.code == 2
        err = capsys.readouterr().err
        assert "https" in err and "--allow-http" in err
        assert server.registered == []

    def test_http_on_a_private_network_when_allowed(self, server, tmp_path):
        env = setup(server, tmp_path, "--allow-http", base="http://10.0.0.5/auth_orchestrator")
        lines = env.splitlines()
        assert "SSO_ALLOW_HTTP=true" in lines  # its own line: no comment after the value
        assert lines[lines.index("SSO_ALLOW_HTTP=true") - 1].startswith("# http")

    def test_http_on_this_machine_is_fine(self, server, tmp_path):
        env = setup(server, tmp_path, base="http://localhost:8010/auth_orchestrator")
        assert "SSO_ALLOW_HTTP" not in env


class TestSetupCode:
    def test_set_up_with_a_code_then_check(self, server, tmp_path, capsys):
        env = setup(server, tmp_path, how=("--code", CODE))
        assert f"SSO_CLIENT_ID={APP_ID}" in env
        assert "SSO_CLIENT_PRIVATE_KEY_PATH=./keys/my_app_private.pem" in env
        assert server.codes[CODE] is True and len(server.registered) == 1
        assert server.landing_url == "https://app.test/sso"
        out = capsys.readouterr().out
        assert "setup code accepted for My App" in out
        assert "can be opened from: the SSO portal, insignai" in out
        check(str(tmp_path / ".env"), http=server.orchestrator().client())
        assert "All good" in capsys.readouterr().out

    def test_the_code_from_the_environment(self, server, tmp_path, monkeypatch):
        monkeypatch.setenv("SSO_SETUP_CODE", CODE)
        setup(server, tmp_path, how=())
        assert server.codes[CODE] is True

    def test_a_used_code(self, server, tmp_path, capsys):
        setup(server, tmp_path, how=("--code", CODE))
        with pytest.raises(SystemExit) as exit_:
            setup(server, tmp_path, how=("--code", CODE))
        assert exit_.value.code == 2
        assert "the setup code was refused (400): This setup code isn't valid" in capsys.readouterr().err

    @pytest.mark.parametrize("how, words", [
        (("--code", "not-a-code"), "doesn't look like a setup code"),
        (("--code", CODE, "--client-id", "other_app"), "doesn't match the setup code"),
        ((), "give --code"),
    ])
    def test_wrong_input(self, server, tmp_path, capsys, how, words):
        with pytest.raises(SystemExit):
            setup(server, tmp_path, how=how)
        assert words in capsys.readouterr().err
        assert server.registered == []

    def test_an_older_sso_server(self, server, tmp_path, capsys):
        server.no_setup_endpoint = True
        with pytest.raises(SystemExit):
            setup(server, tmp_path, how=("--code", CODE))
        assert "doesn't take setup codes yet" in capsys.readouterr().err

    def test_no_unsigned_request_but_the_code_itself(self, server, tmp_path):
        setup(server, tmp_path, how=("--code", CODE))
        # The config came with the setup answer: no GET at all.
        assert [(m, p) for m, p, _ in server.paths] == [("POST", "/sso/setup")]

    def test_pinning_the_sso_key_with_a_code(self, server, tmp_path, orchestrator_keys):
        env = setup(server, tmp_path, "--pin-orchestrator-key", how=("--code", CODE))
        assert "SSO_ORCHESTRATOR_PUBLIC_KEY_PATH=./keys/orchestrator_public.pem" in env
        assert (tmp_path / "keys" / "orchestrator_public.pem").read_text(encoding="utf-8") == orchestrator_keys.public_pem

    def test_an_older_sso_server_without_config_in_the_answer(self, server, tmp_path, capsys):
        server.older_server = True
        env = setup(server, tmp_path, "--pin-orchestrator-key", how=("--code", CODE))
        assert "SSO_ORCHESTRATOR_PUBLIC_KEY_PATH=" in env
        assert ("GET", "/sso/config", True) in server.paths  # read as the app, after registering
        check(str(tmp_path / ".env"), http=server.orchestrator().client())
        assert "All good" in capsys.readouterr().out

    def test_allowed_sources_stay_with_the_admins(self, server, tmp_path, capsys):
        setup(server, tmp_path, "--allowed-sources", "persona_ai", how=("--code", CODE))
        assert "--allowed-sources is ignored with --code" in capsys.readouterr().out

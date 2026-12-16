"""LaunchClient: settings, safety checks, redeem, launch, keys, errors."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import threading
from types import SimpleNamespace

import httpx
import jwt
import pytest

from conftest import APP_ID, BASE, make_keypair
from sso_client import (
    REASONS,
    EmailNotVerified,
    InvalidLaunchCode,
    LaunchClient,
    LaunchConfigError,
    LaunchRejected,
    LazyLaunchClient,
    OrchestratorUnavailable,
    Reason,
)
from sso_client import launch as launch_module


# =============================================================================
# Settings: from anywhere, with clear messages
# =============================================================================

class TestSettings:
    def test_three_settings_are_enough(self, settings):
        client = LaunchClient.from_config(settings)
        assert client.client_id == APP_ID
        assert client.launch_endpoint == f"{BASE}/sso/launch"
        assert client.redeem_endpoint == f"{BASE}/sso/redeem"
        assert client.config_uri == f"{BASE}/sso/config"

    def test_settings_object_with_attributes(self, settings):
        # A settings class or a config module: attributes, not keys.
        client = LaunchClient.from_config(SimpleNamespace(**settings))
        assert client.client_id == APP_ID

    def test_lower_case_names_and_secret_values(self, settings):
        class Secret:
            def __init__(self, value):
                self._value = value

            def get_secret_value(self):
                return self._value

        source = SimpleNamespace(sso_client_id=APP_ID, sso_orchestrator_url=BASE,
                                 sso_client_private_key=Secret(settings["SSO_CLIENT_PRIVATE_KEY"]))
        assert LaunchClient.from_config(source).client_id == APP_ID

    def test_environment_is_the_default(self, settings, monkeypatch):
        for name, value in settings.items():
            monkeypatch.setenv(name, value)
        assert LaunchClient.from_env().client_id == APP_ID
        assert LaunchClient.from_config().client_id == APP_ID

    def test_key_on_one_line_or_quoted(self, settings, app_keys):
        one_line = app_keys.private_pem.strip().replace("\n", "\\n")
        for value in (one_line, f'"{one_line}"', app_keys.private_pem.replace("\n", "\r\n")):
            assert LaunchClient.from_config({**settings, "SSO_CLIENT_PRIVATE_KEY": value}).client_id == APP_ID

    def test_key_from_a_file(self, settings, app_keys, tmp_path):
        path = tmp_path / "my_app_private.pem"
        path.write_text(app_keys.private_pem)
        source = {**settings, "SSO_CLIENT_PRIVATE_KEY": "", "SSO_CLIENT_PRIVATE_KEY_PATH": str(path)}
        assert LaunchClient.from_config(source).client_id == APP_ID

    def test_dot_env_file_quotes_comments_and_relative_paths(self, app_keys, tmp_path, monkeypatch):
        from sso_client import load_env_file

        (tmp_path / "keys").mkdir()
        (tmp_path / "keys" / "k.pem").write_text(app_keys.private_pem, encoding="utf-8")
        (tmp_path / ".env").write_text(
            "# the SSO block\n"
            "SSO_SDK_TEST_ONLY_IN_FILE=x\n"
            "NOT_OURS_SSO_SDK_TEST=x\n"
            f"export SSO_CLIENT_ID={APP_ID}   # our id\n"
            "SSO_CLIENT_PRIVATE_KEY_PATH='./keys/k.pem'  # relative to the .env\n"
            f'SSO_ORCHESTRATOR_URL="{BASE}" # quoted\n'
            "SSO_REQUIRE_VERIFIED_EMAIL=true #on\n", encoding="utf-8")
        monkeypatch.chdir(tmp_path.parent)  # started from another folder
        assert load_env_file(str(tmp_path / ".env")) is True
        built = LaunchClient.from_config()
        assert (built.client_id, built.redeem_endpoint, built.require_verified_email) == (
            APP_ID, f"{BASE}/sso/redeem", True)
        assert "NOT_OURS_SSO_SDK_TEST" not in os.environ  # only SSO_* lines are read

    def test_a_set_variable_wins_over_the_dot_env_file(self, tmp_path, monkeypatch):
        from sso_client import load_env_file

        (tmp_path / ".env").write_text("SSO_CLIENT_ID=from_file\n", encoding="utf-8")
        monkeypatch.setenv("SSO_CLIENT_ID", "from_env")
        load_env_file(str(tmp_path / ".env"))
        assert os.environ["SSO_CLIENT_ID"] == "from_env"
        assert load_env_file(str(tmp_path / "missing.env")) is False

    @pytest.mark.parametrize("missing,words", [
        ("SSO_CLIENT_ID", "SSO_CLIENT_ID is not set"),
        ("SSO_CLIENT_PRIVATE_KEY", "SSO_CLIENT_PRIVATE_KEY"),
        ("SSO_ORCHESTRATOR_URL", "SSO_ORCHESTRATOR_URL"),
    ])
    def test_a_missing_setting_is_named(self, settings, missing, words):
        with pytest.raises(LaunchConfigError) as exc:
            LaunchClient.from_config({**settings, missing: ""})
        assert words in exc.value.message
        assert exc.value.reason == Reason.SSO_UNAVAILABLE

    def test_a_missing_key_file_is_named(self, settings, tmp_path):
        source = {**settings, "SSO_CLIENT_PRIVATE_KEY": "", "SSO_CLIENT_PRIVATE_KEY_PATH": str(tmp_path / "nope.pem")}
        with pytest.raises(LaunchConfigError) as exc:
            LaunchClient.from_config(source)
        assert exc.value.code == "config_key_file" and "nope.pem" in exc.value.message

    @pytest.mark.parametrize("bad", ["SECRETSECRET", "-----BEGIN PRIVATE KEY-----/nSECRETSECRET/n-----END PRIVATE KEY-----"])
    def test_a_bad_key_fails_at_once_without_showing_it(self, settings, bad):
        with pytest.raises(LaunchConfigError) as exc:
            LaunchClient.from_config({**settings, "SSO_CLIENT_PRIVATE_KEY": bad})
        assert exc.value.code == "config_private_key"
        assert "SECRET" not in str(exc.value) and exc.value.__cause__ is None

    def test_a_small_key_is_refused(self, settings):
        small = make_keypair(1024)
        with pytest.raises(LaunchConfigError) as exc:
            LaunchClient.from_config({**settings, "SSO_CLIENT_PRIVATE_KEY": small.private_pem})
        assert "2048" in exc.value.message

    def test_bad_client_id(self, settings):
        with pytest.raises(LaunchConfigError) as exc:
            LaunchClient.from_config({**settings, "SSO_CLIENT_ID": "my app!"})
        assert exc.value.code == "config_client_id"

    def test_repr_never_shows_the_key(self, client, app_keys):
        assert "PRIVATE" not in repr(client) and app_keys.private_pem[40:60] not in repr(client)


# =============================================================================
# https only
# =============================================================================

class TestHttps:
    @pytest.mark.parametrize("url", ["http://sso.example.com/auth_orchestrator", "http://10.0.0.5:8010/x"])
    def test_http_to_another_machine_is_refused(self, settings, url):
        with pytest.raises(LaunchConfigError) as exc:
            LaunchClient.from_config({**settings, "SSO_ORCHESTRATOR_URL": url})
        assert exc.value.code == "config_insecure_url" and "SSO_ALLOW_HTTP" in exc.value.message

    @pytest.mark.parametrize("host", ["localhost", "127.0.0.1", "[::1]"])
    def test_http_on_this_machine_is_fine(self, settings, host):
        LaunchClient.from_config({**settings, "SSO_ORCHESTRATOR_URL": f"http://{host}:8010/auth_orchestrator"})

    def test_http_on_a_private_network_when_allowed(self, settings, caplog):
        with caplog.at_level(logging.WARNING, logger="sso_client"):
            client = LaunchClient.from_config({**settings, "SSO_ORCHESTRATOR_URL": "http://sso:8010/x",
                                               "SSO_ALLOW_HTTP": "true"})
        assert client.allow_http and "private network" in caplog.text

    def test_not_a_url(self, settings):
        with pytest.raises(LaunchConfigError) as exc:
            LaunchClient.from_config({**settings, "SSO_ORCHESTRATOR_URL": "sso.example.com"})
        assert exc.value.code == "config_url"


# =============================================================================
# Redeem (being opened)
# =============================================================================

class TestRedeem:
    def test_identity(self, client, orchestrator):
        code = orchestrator.issue_code("Priya@Example.com", source="persona_ai", context={"action": "open"},
                                       org_id="o1", org_name="Acme", org_role="Owner")
        identity = client.redeem(code)
        assert identity.email == "priya@example.com"
        assert identity.source == "persona_ai" and identity.context == {"action": "open"}
        assert identity.email_verified is True
        assert (identity.org_id, identity.org_name, identity.org_role) == ("o1", "Acme", "Owner")

    def test_older_orchestrators_dont_say_whether_the_email_is_confirmed(self, client, orchestrator):
        identity = client.redeem(orchestrator.issue_code(email_verified=None))
        assert identity.email_verified is None and identity.org_id is None

    def test_a_code_works_once(self, client, orchestrator):
        code = orchestrator.issue_code()
        client.redeem(code)
        with pytest.raises(InvalidLaunchCode) as exc:
            client.redeem(code)
        assert exc.value.reason == Reason.INVALID_CODE and exc.value.http_status == 400

    @pytest.mark.parametrize("code", [None, "", "short", "x" * 30 + "!", 12345])
    def test_a_broken_code_never_reaches_the_orchestrator(self, client, orchestrator, code):
        with pytest.raises(InvalidLaunchCode):
            client.redeem(code)
        assert ("POST", "/sso/redeem") not in orchestrator.requests

    def test_the_orchestrator_key_is_fetched_before_the_code_is_spent(self, client, orchestrator):
        orchestrator.down = True
        code = orchestrator.issue_code()
        with pytest.raises(OrchestratorUnavailable):
            client.redeem(code)
        assert orchestrator.codes[code]["used"] is False

    def test_require_verified_email(self, settings, orchestrator):
        client = LaunchClient.from_config({**settings, "SSO_REQUIRE_VERIFIED_EMAIL": "true"},
                                          http_client=orchestrator.client())
        assert client.redeem(orchestrator.issue_code(email_verified=True)).email == "priya@example.com"
        for unconfirmed in (False, None):
            with pytest.raises(EmailNotVerified) as exc:
                client.redeem(orchestrator.issue_code(email_verified=unconfirmed))
            assert exc.value.reason == Reason.EMAIL_NOT_VERIFIED and exc.value.http_status == 403

    def test_our_key_not_accepted_is_a_setup_problem(self, settings, orchestrator, other_keys):
        client = LaunchClient.from_config({**settings, "SSO_CLIENT_PRIVATE_KEY": other_keys.private_pem},
                                          http_client=orchestrator.client())
        with pytest.raises(LaunchRejected) as exc:
            client.redeem(orchestrator.issue_code())
        assert exc.value.code == "invalid_client"
        assert exc.value.reason == Reason.SSO_UNAVAILABLE

    def test_orchestrator_down(self, client, orchestrator):
        client.redeem(orchestrator.issue_code())  # keys are cached now
        orchestrator.down = True
        with pytest.raises(OrchestratorUnavailable) as exc:
            client.redeem(orchestrator.issue_code())
        assert exc.value.reason == Reason.SSO_UNAVAILABLE and exc.value.http_status == 503

    def test_orchestrator_5xx(self, client, orchestrator):
        orchestrator.redeem_error = httpx.Response(502, text="Bad Gateway")
        with pytest.raises(OrchestratorUnavailable) as exc:
            client.redeem(orchestrator.issue_code())
        assert exc.value.code == "orchestrator_error"

    def test_one_retry_on_a_failed_connection_with_a_fresh_assertion(self, settings, orchestrator):
        calls = []

        def flaky(request):
            if request.method == "POST":
                assertion = json.loads(request.content)["client_assertion"]
                calls.append(jwt.decode(assertion, options={"verify_signature": False})["jti"])
                if len(calls) == 1:
                    raise httpx.ConnectError("reset", request=request)
            return orchestrator.handle(request)

        client = LaunchClient.from_config(settings, http_client=httpx.Client(transport=httpx.MockTransport(flaky)))
        assert client.redeem(orchestrator.issue_code()).email == "priya@example.com"
        assert len(calls) == 2 and calls[0] != calls[1]


# =============================================================================
# Identity token checks
# =============================================================================

class TestIdentityToken:
    @pytest.fixture
    def ready(self, client, orchestrator):
        client.redeem(orchestrator.issue_code())  # loads the keys
        return client

    def test_signed_by_someone_else(self, ready, orchestrator, other_keys):
        with pytest.raises(LaunchRejected) as exc:
            ready.verify_identity_token(orchestrator.token("a@b.co", keys=other_keys))
        assert exc.value.reason == Reason.SSO_REJECTED and exc.value.http_status == 403

    def test_meant_for_another_app(self, ready, orchestrator):
        with pytest.raises(LaunchRejected):
            ready.verify_identity_token(orchestrator.token("a@b.co", audience="other_app"))

    def test_expired(self, ready, orchestrator):
        with pytest.raises(LaunchRejected):
            ready.verify_identity_token(orchestrator.token("a@b.co", exp=1, iat=0, nbf=0))

    def test_email_must_match_subject(self, ready, orchestrator):
        with pytest.raises(LaunchRejected):
            ready.verify_identity_token(orchestrator.token("a@b.co", sub="x@y.co"))

    def test_none_algorithm(self, ready):
        unsigned = jwt.encode({"sub": "a@b.co", "email": "a@b.co"}, key=None, algorithm="none")
        with pytest.raises(LaunchRejected):
            ready.verify_identity_token(unsigned)

    def test_garbage(self, ready):
        with pytest.raises(LaunchRejected):
            ready.verify_identity_token("not.a.token")


# =============================================================================
# The orchestrator changing keys
# =============================================================================

class TestKeyRotation:
    def test_a_new_orchestrator_key_is_picked_up(self, client, orchestrator, monkeypatch):
        monkeypatch.setattr(launch_module, "KEY_REFRESH_MIN_SECONDS", 0)
        client.redeem(orchestrator.issue_code())
        orchestrator.rotate(make_keypair(), kid="2027-01")
        assert client.redeem(orchestrator.issue_code()).email == "priya@example.com"

    def test_same_kid_new_key_is_picked_up(self, client, orchestrator, monkeypatch):
        monkeypatch.setattr(launch_module, "KEY_REFRESH_MIN_SECONDS", 0)
        client.redeem(orchestrator.issue_code())
        orchestrator.rotate(make_keypair(), kid="orchestrator")
        assert client.redeem(orchestrator.issue_code()).email == "priya@example.com"

    def test_keys_are_not_fetched_again_and_again(self, client, orchestrator):
        client.redeem(orchestrator.issue_code())
        orchestrator.rotate(make_keypair(), kid="orchestrator")
        with pytest.raises(LaunchRejected):
            client.redeem(orchestrator.issue_code())  # refreshed too recently: refused, not refetched
        assert orchestrator.requests.count(("GET", "/sso/config")) == 1

    def test_a_pinned_key_is_the_only_one_trusted(self, settings, orchestrator, orchestrator_keys):
        client = LaunchClient.from_config({**settings, "SSO_ORCHESTRATOR_PUBLIC_KEY": orchestrator_keys.public_pem},
                                          http_client=orchestrator.client())
        assert client.redeem(orchestrator.issue_code()).email == "priya@example.com"
        assert ("GET", "/sso/config") not in orchestrator.requests
        orchestrator.rotate(make_keypair(), kid="new")
        with pytest.raises(LaunchRejected):
            client.redeem(orchestrator.issue_code())

    def test_works_with_the_published_key_alone(self, client, orchestrator):
        # Older orchestrators: no jwks_uri / an empty key set.
        original = orchestrator.handle

        def no_jwks(request):
            if request.url.path.endswith("/sso/jwks.json"):
                return httpx.Response(404)
            return original(request)

        orchestrator.handle = no_jwks
        client._http = orchestrator.client()
        assert client.redeem(orchestrator.issue_code()).email == "priya@example.com"


# =============================================================================
# Launch (opening another app)
# =============================================================================

class TestLaunch:
    def test_launch_url(self, client, orchestrator):
        url = client.launch_url("insignai", "Priya@Example.com", {"action": "optibot_prompt"})
        assert url.startswith("https://target.test/sso#code=")
        [sent] = orchestrator.launches
        assert sent["client_id"] == APP_ID and sent["target"] == "insignai"
        assert sent["context"] == {"action": "optibot_prompt"}

    @pytest.mark.parametrize("code,reason,status", [
        ("source_not_allowed", Reason.SOURCE_NOT_ALLOWED, 403),
        ("access_denied", Reason.ACCESS_DENIED, 403),
        ("unknown_target", Reason.UNKNOWN_TARGET, 404),
        ("target_not_launchable", Reason.TARGET_NOT_LAUNCHABLE, 409),
        ("context_too_large", Reason.INVALID_REQUEST, 422),
    ])
    def test_refusals_have_reasons(self, client, orchestrator, code, reason, status):
        orchestrator.launch_error = httpx.Response(403, json={"detail": {"code": code, "message": "no"}})
        with pytest.raises(LaunchRejected) as exc:
            client.launch_url("insignai", "priya@example.com")
        assert (exc.value.reason, exc.value.http_status) == (reason, status)

    @pytest.mark.parametrize("target,email,context", [
        ("bad target!", "a@b.co", None), ("insignai", "nope", None), ("insignai", "a@b.co", ["x"]),
    ])
    def test_bad_input_is_refused_locally(self, client, orchestrator, target, email, context):
        with pytest.raises(LaunchRejected) as exc:
            client.launch_url(target, email, context)
        assert exc.value.reason == Reason.INVALID_REQUEST
        assert ("POST", "/sso/launch") not in orchestrator.requests


# =============================================================================
# Async, one HTTP client, errors
# =============================================================================

class TestAsyncAndHttp:
    def test_async_calls(self, client, orchestrator):
        async def main():
            identity = await client.aredeem(orchestrator.issue_code())
            url = await client.alaunch_url("insignai", identity.email)
            return identity, url

        identity, url = asyncio.run(main())
        assert identity.email == "priya@example.com" and url.startswith("https://")

    def test_async_errors_are_the_same(self, client):
        async def main():
            await client.aredeem("short")

        with pytest.raises(InvalidLaunchCode):
            asyncio.run(main())

    def test_one_http_client_without_keep_alive(self, settings):
        client = LaunchClient.from_config(settings)
        first = client._http_client()
        assert client._http_client() is first
        pool = first._transport._pool
        assert pool._max_keepalive_connections == 0
        client.close()
        assert client._http is None

    def test_thread_safe_http_client(self, settings):
        client = LaunchClient.from_config(settings)
        seen = []
        threads = [threading.Thread(target=lambda: seen.append(client._http_client())) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert len({id(c) for c in seen}) == 1
        client.close()

    def test_a_client_you_pass_in_is_not_closed(self, settings, orchestrator):
        mine = orchestrator.client()
        LaunchClient.from_config(settings, http_client=mine).close()
        assert not mine.is_closed


class TestReasons:
    def test_no_reason_answers_401(self):
        assert all(status != 401 for status, _ in REASONS.values())

    def test_every_reason_has_a_message(self):
        names = [v for k, v in vars(Reason).items() if not k.startswith("_")]
        assert sorted(names) == sorted(REASONS)
        assert all(message for _, message in REASONS.values())


class TestLazyClient:
    def test_not_set_up(self, caplog):
        lazy = LazyLaunchClient(lambda: LaunchClient.from_config({}))
        with caplog.at_level(logging.ERROR, logger="sso_client"):
            assert "SSO_CLIENT_ID" in lazy.check()
            lazy.check()
        assert caplog.text.count("SSO is off") == 1  # said once, not on every call
        with pytest.raises(LaunchConfigError):
            lazy.redeem("x" * 30)
        assert lazy.client_id is None

    def test_built_when_first_needed_and_kept(self, settings):
        built = []

        def factory():
            built.append(1)
            return LaunchClient.from_config(settings)

        lazy = LazyLaunchClient(factory)
        assert built == []
        assert lazy.client_id is None
        assert lazy.get() is lazy.get() and built == [1]
        assert lazy.client_id == APP_ID and lazy.problem is None

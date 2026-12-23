"""add_sso(): SSO for a FastAPI app in one call."""
from __future__ import annotations

import asyncio
import logging
from types import SimpleNamespace

import httpx
import pytest
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

from conftest import APP_ID, BASE
from sso_client import (
    LaunchConfigError,
    LazyLaunchClient,
    NoAccount,
    Reason,
    add_sso,
)


def login(identity):
    return {"access_token": "session-for-" + identity.email}


def current_user_email(x_user: str = Header(None)) -> str:
    """The app's own auth dependency (here: a header, for the test)."""
    if not x_user:
        raise HTTPException(status_code=401, detail="Not signed in")
    return x_user


@pytest.fixture
def make_app(client):
    def make(**kwargs):
        app = FastAPI()
        kwargs.setdefault("client", client)
        sso = add_sso(app, **kwargs)
        return TestClient(app), sso
    return make


class TestRedeem:
    def test_sign_in(self, make_app, orchestrator):
        http, _ = make_app(on_login=login, prefix="/api")
        response = http.post("/api/sso/login", json={"code": orchestrator.issue_code()})
        assert response.status_code == 200
        assert response.json() == {"access_token": "session-for-priya@example.com"}

    def test_async_on_login_with_the_request_and_a_cookie(self, make_app, orchestrator):
        async def on_login(identity, request):
            response = JSONResponse({"user": identity.email, "path": request.url.path})
            response.set_cookie("session", "abc", httponly=True)
            return response

        http, _ = make_app(on_login=on_login)
        response = http.post("/sso/login", json={"code": orchestrator.issue_code()})
        assert response.json() == {"user": "priya@example.com", "path": "/sso/login"}
        assert "session=abc" in response.headers["set-cookie"]

    def test_no_account(self, make_app, orchestrator):
        def on_login(identity):
            raise NoAccount()

        http, _ = make_app(on_login=on_login)
        response = http.post("/sso/login", json={"code": orchestrator.issue_code("new@example.com")})
        assert response.status_code == 404
        assert response.json()["reason"] == Reason.NO_ACCOUNT
        assert response.json()["email"] == "new@example.com"

    @pytest.mark.parametrize("kwargs", [
        {"json": {}}, {"json": {"code": ""}}, {"json": ["x"]},
        {"content": b"not json", "headers": {"content-type": "application/json"}}, {},
    ])
    def test_missing_or_broken_body(self, make_app, kwargs):
        http, _ = make_app(on_login=login)
        response = http.post("/sso/login", **kwargs)
        assert response.status_code == 400
        assert response.json()["reason"] == Reason.INVALID_CODE

    def test_never_401(self, settings, orchestrator, other_keys):
        from sso_client import LaunchClient

        unknown = LaunchClient.from_config({**settings, "SSO_CLIENT_PRIVATE_KEY": other_keys.private_pem},
                                           http_client=orchestrator.client())
        app = FastAPI()
        add_sso(app, on_login=login, client=unknown)
        response = TestClient(app).post("/sso/login", json={"code": orchestrator.issue_code()})
        assert response.status_code == 503
        assert response.json()["reason"] == Reason.SSO_UNAVAILABLE

    def test_your_own_error_format(self, make_app, orchestrator):
        """InsignAI-style envelope: always HTTP 200, status false."""
        def on_error(failure):
            return {"status": False, "code": failure.reason, "message": failure.message}

        http, _ = make_app(on_login=login, on_error=on_error)
        response = http.post("/sso/login", json={"code": "x" * 40})
        assert response.status_code == 200
        assert response.json()["status"] is False
        assert response.json()["code"] == Reason.INVALID_CODE

    def test_your_http_exception_passes_through(self, make_app, orchestrator):
        def on_login(identity):
            raise HTTPException(status_code=418, detail="teapot")

        http, _ = make_app(on_login=on_login)
        response = http.post("/sso/login", json={"code": orchestrator.issue_code()})
        assert (response.status_code, response.json()) == (418, {"detail": "teapot"})

    def test_documented_in_openapi(self, make_app):
        http, _ = make_app(on_login=login, current_user_email=current_user_email, prefix="/api")
        paths = http.app.openapi()["paths"]
        body = paths["/api/sso/login"]["post"]["requestBody"]["content"]["application/json"]["schema"]
        assert body["required"] == ["code"]
        assert "/api/sso/open" in paths


class TestSetUp:
    def test_from_a_dot_env_file(self, tmp_path, app_keys):
        key_file = tmp_path / "keys" / "my_app_private.pem"
        key_file.parent.mkdir()
        key_file.write_text(app_keys.private_pem, encoding="utf-8")
        env = tmp_path / ".env"
        env.write_text(f"OTHER=1\nSSO_CLIENT_ID={APP_ID}\nSSO_CLIENT_PRIVATE_KEY_PATH=./keys/my_app_private.pem\n"
                       f"SSO_ORCHESTRATOR_URL={BASE}\n", encoding="utf-8")
        sso = add_sso(FastAPI(), on_login=login, env_file=str(env))
        assert isinstance(sso, LazyLaunchClient)
        assert (sso.problem, sso.client_id) == (None, APP_ID)

    def test_from_your_settings_object(self, settings):
        sso = add_sso(FastAPI(), on_login=login, settings=SimpleNamespace(**settings))
        assert (sso.problem, sso.client_id) == (None, APP_ID)

    def test_require_verified_email(self, settings):
        sso = add_sso(FastAPI(), on_login=login, settings=settings, require_verified_email=True)
        assert sso.require_verified_email is True
        sso = add_sso(FastAPI(), on_login=login, settings={**settings, "SSO_REQUIRE_VERIFIED_EMAIL": "true"})
        assert sso.require_verified_email is True

    def test_not_set_up_the_app_still_starts(self, caplog, tmp_path):
        with caplog.at_level(logging.ERROR, logger="sso_client"):
            app = FastAPI()
            sso = add_sso(app, on_login=login, current_user_email=current_user_email,
                          env_file=str(tmp_path / "missing.env"))
        assert sso.problem == "SSO_CLIENT_ID is not set"
        assert "SSO is off on this server: SSO_CLIENT_ID is not set" in caplog.text

        http = TestClient(app)
        response = http.post("/sso/login", json={"code": "x" * 40})
        assert (response.status_code, response.json()["reason"]) == (503, Reason.SSO_UNAVAILABLE)
        response = http.post("/sso/open", json={"target": "persona_ai"}, headers={"x-user": "a@b.co"})
        assert (response.status_code, response.json()["reason"]) == (503, Reason.SSO_UNAVAILABLE)

    def test_the_problem_is_logged_once(self, caplog, tmp_path):
        with caplog.at_level(logging.ERROR, logger="sso_client"):
            app = FastAPI()
            add_sso(app, on_login=login, env_file=str(tmp_path / "missing.env"))
            http = TestClient(app)
            for _ in range(3):
                http.post("/sso/login", json={"code": "x" * 40})
        assert caplog.text.count("SSO is off on this server") == 1

    def test_required(self, tmp_path):
        with pytest.raises(LaunchConfigError, match="SSO is not set up: SSO_CLIENT_ID is not set"):
            add_sso(FastAPI(), on_login=login, env_file=str(tmp_path / "missing.env"), required=True)

    def test_a_bad_setting_is_named(self, settings):
        sso = add_sso(FastAPI(), on_login=login, settings={**settings, "SSO_ORCHESTRATOR_URL": "http://sso.test"})
        assert "https" in sso.problem

    def test_needs_something_to_mount(self, client):
        with pytest.raises(TypeError):
            add_sso(FastAPI(), client=client)


class TestLaunch:
    def test_launch(self, make_app, orchestrator):
        http, _ = make_app(current_user_email=current_user_email, prefix="/api")
        response = http.post("/api/sso/open", json={"target": "persona_ai", "context": {"study": 7}},
                             headers={"x-user": "Priya@Example.com"})
        assert response.status_code == 200
        assert response.json()["launch_url"].startswith("https://target.test/sso#code=")
        assert orchestrator.launches[0]["email"] == "Priya@Example.com"
        assert orchestrator.launches[0]["context"] == {"study": 7}

    def test_your_login_protects_it(self, make_app, orchestrator):
        http, _ = make_app(current_user_email=current_user_email)
        assert http.post("/sso/open", json={"target": "persona_ai"}).status_code == 401
        assert orchestrator.launches == []

    def test_context_built_on_the_server(self, make_app, orchestrator):
        seen = {}

        async def launch_context(target, from_browser, request):
            seen["args"] = (target, from_browser, request.headers["x-user"])
            return {"study_id": 7, "title": "From our database"}

        http, _ = make_app(current_user_email=current_user_email, launch_context=launch_context)
        http.post("/sso/open", json={"target": "persona_ai", "context": {"title": "<script>"}},
                  headers={"x-user": "a@b.co"})
        assert seen["args"] == ("persona_ai", {"title": "<script>"}, "a@b.co")
        assert orchestrator.launches[0]["context"] == {"study_id": 7, "title": "From our database"}

    def test_plain_launch_context_without_the_request(self, make_app, orchestrator):
        http, _ = make_app(current_user_email=current_user_email,
                           launch_context=lambda target, ctx: {"target_was": target})
        http.post("/sso/open", json={"target": "persona_ai"}, headers={"x-user": "a@b.co"})
        assert orchestrator.launches[0]["context"] == {"target_was": "persona_ai"}

    def test_refused(self, make_app, orchestrator):
        orchestrator.launch_error = httpx.Response(
            403, json={"detail": {"code": "source_not_allowed", "message": "no"}})
        http, _ = make_app(current_user_email=current_user_email)
        response = http.post("/sso/open", json={"target": "persona_ai"}, headers={"x-user": "a@b.co"})
        assert (response.status_code, response.json()["reason"]) == (403, Reason.SOURCE_NOT_ALLOWED)

    def test_missing_target(self, make_app, orchestrator):
        http, _ = make_app(current_user_email=current_user_email)
        response = http.post("/sso/open", json={}, headers={"x-user": "a@b.co"})
        assert (response.status_code, response.json()["reason"]) == (422, Reason.INVALID_REQUEST)

    def test_targets_the_server_picks_the_app(self, make_app, orchestrator):
        seen = {}

        def launch_context(target, from_browser):
            seen["target"] = target
            return {}

        http, _ = make_app(current_user_email=current_user_email, launch_context=launch_context,
                           targets={"persona": "persona_ai"})
        response = http.post("/sso/open", json={"target": "persona"}, headers={"x-user": "a@b.co"})
        assert response.status_code == 200
        assert orchestrator.launches[0]["target"] == "persona_ai"
        assert seen["target"] == "persona"

    def test_targets_refuse_any_other_name(self, make_app, orchestrator):
        http, _ = make_app(current_user_email=current_user_email, targets={"persona": "persona_ai"})
        for body in ({"target": "persona_ai"}, {"target": "other"}, {}):
            response = http.post("/sso/open", json=body, headers={"x-user": "a@b.co"})
            assert (response.status_code, response.json()["reason"]) == (404, Reason.UNKNOWN_TARGET)
        assert orchestrator.launches == []

    def test_targets_from_one_setting_per_app(self, make_app, orchestrator, settings):
        http, _ = make_app(current_user_email=current_user_email,
                           settings={**settings, "SSO_TARGET_PERSONA": " persona_ai ", "SSO_TARGET_OTHER": "x_app"})
        assert http.post("/sso/open", json={"target": "persona"}, headers={"x-user": "a@b.co"}).status_code == 200
        assert orchestrator.launches[0]["target"] == "persona_ai"
        response = http.post("/sso/open", json={"target": "persona_ai"}, headers={"x-user": "a@b.co"})
        assert response.json()["reason"] == Reason.UNKNOWN_TARGET

    def test_targets_from_a_settings_object(self, make_app, orchestrator, settings):
        obj = SimpleNamespace(**settings, sso_target_persona="persona_ai")
        http, _ = make_app(current_user_email=current_user_email, settings=obj)
        assert http.post("/sso/open", json={"target": "persona"}, headers={"x-user": "a@b.co"}).status_code == 200
        assert orchestrator.launches[0]["target"] == "persona_ai"

    def test_without_targets_the_browser_names_the_app(self, make_app, orchestrator, settings):
        http, _ = make_app(current_user_email=current_user_email,
                           settings={**settings, "SSO_TARGET_EMPTY": ""})
        assert http.post("/sso/open", json={"target": "persona_ai"}, headers={"x-user": "a@b.co"}).status_code == 200
        assert orchestrator.launches[0]["target"] == "persona_ai"

    def test_the_returned_client_opens_apps_from_your_own_routes(self, make_app, orchestrator):
        _, sso = make_app(on_login=login)
        url = asyncio.run(sso.alaunch_url("persona_ai", "a@b.co", {"study": 7}))
        assert url.startswith("https://target.test/sso#code=")

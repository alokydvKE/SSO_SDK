"""handle_redeem / handle_launch: the sign-in flow every framework shares."""
from __future__ import annotations

import asyncio
import contextvars
import logging
import threading

import pytest

from conftest import APP_ID
from sso_client import (
    AccountDisabled,
    LaunchClient,
    LaunchConfigError,
    LazyLaunchClient,
    NoAccount,
    Reason,
    SignInFailure,
    SignInRefused,
    ahandle_launch,
    ahandle_redeem,
    handle_launch,
    handle_redeem,
)

request_id = contextvars.ContextVar("request_id", default=None)


def session_for(identity):
    return {"access_token": "app-session-for-" + identity.email}


class HTTPException(Exception):
    """Stands in for a framework's own HTTP error (FastAPI, werkzeug...)."""


def not_set_up() -> LazyLaunchClient:
    def build():
        raise LaunchConfigError("SSO_CLIENT_ID is not set", code="config_client_id")
    return LazyLaunchClient(build)


class TestSignIn:
    def test_signs_in(self, client, orchestrator):
        code = orchestrator.issue_code("Priya@Example.com")
        assert handle_redeem(client, {"code": code}, on_login=session_for) == {
            "access_token": "app-session-for-priya@example.com"}

    def test_takes_the_code_alone(self, client, orchestrator):
        code = orchestrator.issue_code()
        assert handle_redeem(client, code, on_login=session_for)["access_token"]

    def test_on_login_may_take_the_request(self, client, orchestrator):
        seen = {}

        def on_login(identity, request):
            seen["request"] = request
            return "ok"

        handle_redeem(client, {"code": orchestrator.issue_code()}, on_login=on_login, request="the-request")
        assert seen == {"request": "the-request"}

    def test_identity_has_what_the_app_needs(self, client, orchestrator):
        code = orchestrator.issue_code("a@b.co", source="persona_ai", context={"study": 7},
                                       org_id="org-1", org_name="Acme", org_role="Admin")
        identity = handle_redeem(client, {"code": code}, on_login=lambda i: i)
        assert (identity.email, identity.source, identity.context) == ("a@b.co", "persona_ai", {"study": 7})
        assert (identity.email_verified, identity.org_id, identity.org_name, identity.org_role) == (
            True, "org-1", "Acme", "Admin")


class TestRefusals:
    def test_no_account(self, client, orchestrator):
        def on_login(identity):
            raise NoAccount()

        body, status = handle_redeem(client, {"code": orchestrator.issue_code("new@example.com")}, on_login=on_login)
        assert status == 404
        assert body["reason"] == Reason.NO_ACCOUNT
        assert body["email"] == "new@example.com"
        assert "account" in body["message"]

    def test_account_disabled(self, client, orchestrator):
        def on_login(identity):
            raise AccountDisabled()

        body, status = handle_redeem(client, {"code": orchestrator.issue_code()}, on_login=on_login)
        assert (body["reason"], status) == (Reason.ACCOUNT_DISABLED, 403)

    def test_your_own_reason_message_status_and_fields(self, client, orchestrator):
        def on_login(identity):
            raise SignInRefused("Your trial has ended.", reason="TRIAL_ENDED", status=402,
                                upgrade_url="https://app.test/upgrade")

        body, status = handle_redeem(client, {"code": orchestrator.issue_code()}, on_login=on_login)
        assert status == 402
        assert body == {"reason": "TRIAL_ENDED", "message": "Your trial has ended.",
                        "email": "priya@example.com", "upgrade_url": "https://app.test/upgrade"}

    def test_your_own_reason_gets_a_safe_default(self, client, orchestrator):
        def on_login(identity):
            raise SignInRefused(reason="SEATS_FULL")

        body, status = handle_redeem(client, {"code": orchestrator.issue_code()}, on_login=on_login)
        assert (body["reason"], status) == ("SEATS_FULL", 403)
        assert body["message"]

    def test_a_bug_in_on_login_is_a_server_error_that_hides_the_details(self, client, orchestrator, caplog):
        def on_login(identity):
            raise ValueError("db password is hunter2")

        with caplog.at_level(logging.ERROR, logger="sso_client"):
            body, status = handle_redeem(client, {"code": orchestrator.issue_code()}, on_login=on_login)
        assert (body["reason"], status) == (Reason.SERVER_ERROR, 500)
        assert "hunter2" not in str(body)
        assert "hunter2" in caplog.text  # in your logs, with the traceback

    def test_your_frameworks_http_errors_pass_through(self, client, orchestrator):
        def on_login(identity):
            raise HTTPException("teapot")

        with pytest.raises(HTTPException):
            handle_redeem(client, {"code": orchestrator.issue_code()}, on_login=on_login)


class TestFailures:
    @pytest.mark.parametrize("body", [None, {}, {"code": ""}, {"code": 42}, {"other": "x"}, "short"])
    def test_missing_or_broken_code(self, client, body):
        result, status = handle_redeem(client, body, on_login=session_for)
        assert (result["reason"], status) == (Reason.INVALID_CODE, 400)

    def test_used_code(self, client, orchestrator):
        code = orchestrator.issue_code()
        handle_redeem(client, {"code": code}, on_login=session_for)
        body, status = handle_redeem(client, {"code": code}, on_login=session_for)
        assert (body["reason"], status) == (Reason.INVALID_CODE, 400)

    def test_access_denied_by_the_sso(self, client, orchestrator):
        import httpx
        orchestrator.redeem_error = httpx.Response(
            403, json={"detail": {"code": "access_denied", "message": "No access to my_app"}})
        body, status = handle_redeem(client, {"code": orchestrator.issue_code()}, on_login=session_for)
        assert (body["reason"], status) == (Reason.ACCESS_DENIED, 403)

    def test_sso_down(self, client, orchestrator, caplog):
        orchestrator.down = True
        with caplog.at_level(logging.ERROR, logger="sso_client"):
            body, status = handle_redeem(client, {"code": orchestrator.issue_code()}, on_login=session_for)
        assert (body["reason"], status) == (Reason.SSO_UNAVAILABLE, 503)
        assert "SSO_UNAVAILABLE" in caplog.text

    def test_sso_not_set_up(self):
        body, status = handle_redeem(not_set_up(), {"code": "x" * 40}, on_login=session_for)
        assert (body["reason"], status) == (Reason.SSO_UNAVAILABLE, 503)

    def test_unverified_email_names_the_person(self, settings, orchestrator):
        with LaunchClient.from_config(settings, http_client=orchestrator.client(),
                                      require_verified_email=True) as strict:
            code = orchestrator.issue_code("new@example.com", email_verified=False)
            body, status = handle_redeem(strict, {"code": code}, on_login=session_for)
        assert (body["reason"], status, body["email"]) == (Reason.EMAIL_NOT_VERIFIED, 403, "new@example.com")

    def test_never_401(self, client, orchestrator, other_keys, settings):
        statuses = [handle_redeem(client, {"code": "x" * 40}, on_login=session_for)[1]]
        with LaunchClient.from_config({**settings, "SSO_CLIENT_PRIVATE_KEY": other_keys.private_pem},
                                      http_client=orchestrator.client()) as unknown_key:
            statuses.append(handle_redeem(unknown_key, {"code": orchestrator.issue_code()},
                                          on_login=session_for)[1])
        assert 401 not in statuses

    def test_the_code_is_never_logged(self, client, orchestrator, caplog):
        code = orchestrator.issue_code()
        with caplog.at_level(logging.DEBUG, logger="sso_client"):
            handle_redeem(client, {"code": code}, on_login=session_for)
            handle_redeem(client, {"code": code}, on_login=session_for)
        assert code not in caplog.text


class TestOnError:
    def test_your_own_error_format(self, client, orchestrator):
        """Apps with their own envelope (and frontends that log out on 401)."""
        def on_error(failure: SignInFailure):
            return {"status": False, "error_code": failure.reason, "message": failure.message}

        def on_login(identity):
            raise NoAccount()

        result = handle_redeem(client, {"code": orchestrator.issue_code()}, on_login=on_login, on_error=on_error)
        assert result == {"status": False, "error_code": "NO_ACCOUNT",
                          "message": NoAccount().message}

    def test_on_error_gets_the_details_for_logs_and_the_request(self, client, orchestrator):
        seen = []

        def on_error(failure, request):
            seen.append((failure, request))
            return "handled"

        orchestrator.down = True
        assert handle_redeem(client, {"code": orchestrator.issue_code()}, on_login=session_for,
                             on_error=on_error, request="req") == "handled"
        failure, request = seen[0]
        assert request == "req"
        assert failure.code == "unreachable"
        assert "connection refused" in failure.detail

    def test_to_dict_leaves_out_an_unknown_email(self):
        failure = SignInFailure(reason=Reason.INVALID_CODE, message="m", status=400)
        assert failure.to_dict() == {"reason": "INVALID_CODE", "message": "m"}

    def test_async_hooks_need_the_async_handler(self, client, orchestrator):
        async def on_login(identity):
            return "never"

        with pytest.raises(TypeError, match="ahandle_redeem"):
            handle_redeem(client, {"code": orchestrator.issue_code()}, on_login=on_login)


class TestAsync:
    def test_async_on_login(self, client, orchestrator):
        async def on_login(identity):
            await asyncio.sleep(0)
            return session_for(identity)

        result = asyncio.run(ahandle_redeem(client, {"code": orchestrator.issue_code()}, on_login=on_login))
        assert result["access_token"] == "app-session-for-priya@example.com"

    def test_plain_on_login_runs_off_the_event_loop_with_the_request_context(self, client, orchestrator):
        seen = {}

        def on_login(identity):  # e.g. a blocking database call
            seen["thread"] = threading.current_thread()
            seen["request_id"] = request_id.get()
            return "ok"

        async def main():
            request_id.set("req-42")
            seen["loop_thread"] = threading.current_thread()
            return await ahandle_redeem(client, {"code": orchestrator.issue_code()}, on_login=on_login)

        assert asyncio.run(main()) == "ok"
        assert seen["thread"] is not seen["loop_thread"]
        assert seen["request_id"] == "req-42"

    def test_async_refusal_and_async_on_error(self, client, orchestrator):
        async def on_login(identity):
            raise NoAccount()

        async def on_error(failure):
            return ("custom", failure.reason)

        result = asyncio.run(ahandle_redeem(client, {"code": orchestrator.issue_code()},
                                            on_login=on_login, on_error=on_error))
        assert result == ("custom", Reason.NO_ACCOUNT)

    def test_async_failure_default(self, client):
        body, status = asyncio.run(ahandle_redeem(client, {"code": "x" * 40}, on_login=session_for))
        assert (body["reason"], status) == (Reason.INVALID_CODE, 400)

    def test_not_set_up(self):
        body, status = asyncio.run(ahandle_redeem(not_set_up(), {"code": "x" * 40}, on_login=session_for))
        assert (body["reason"], status) == (Reason.SSO_UNAVAILABLE, 503)


class TestLaunch:
    def test_launch(self, client, orchestrator):
        result = handle_launch(client, "persona_ai", "Priya@Example.com", {"study": 7})
        assert result["launch_url"].startswith("https://target.test/sso#code=")
        assert result["expires_in"] == 60
        assert orchestrator.launches[0]["target"] == "persona_ai"
        assert orchestrator.launches[0]["context"] == {"study": 7}
        assert orchestrator.launches[0]["client_id"] == APP_ID

    @pytest.mark.parametrize("code, reason, status", [
        ("source_not_allowed", Reason.SOURCE_NOT_ALLOWED, 403),
        ("unknown_target", Reason.UNKNOWN_TARGET, 404),
        ("target_not_launchable", Reason.TARGET_NOT_LAUNCHABLE, 409),
        ("access_denied", Reason.ACCESS_DENIED, 403),
    ])
    def test_refused(self, client, orchestrator, code, reason, status):
        import httpx
        orchestrator.launch_error = httpx.Response(403, json={"detail": {"code": code, "message": "no"}})
        body, got = handle_launch(client, "persona_ai", "a@b.co")
        assert (body["reason"], got, body["email"]) == (reason, status, "a@b.co")

    def test_bad_target(self, client, orchestrator):
        body, status = handle_launch(client, "../admin", "a@b.co")
        assert (body["reason"], status) == (Reason.INVALID_REQUEST, 422)
        assert orchestrator.launches == []

    def test_async(self, client, orchestrator):
        result = asyncio.run(ahandle_launch(client, "persona_ai", "a@b.co"))
        assert result["launch_url"].startswith("https://")

    def test_not_set_up(self):
        body, status = handle_launch(not_set_up(), "persona_ai", "a@b.co")
        assert (body["reason"], status) == (Reason.SSO_UNAVAILABLE, 503)

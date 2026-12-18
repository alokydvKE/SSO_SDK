"""Signing a user in from a launch code, the same way in every framework.

Your app writes one function, `on_login(identity)`: find the user by
`identity.email` in your database and return what your password login returns.
To refuse, raise NoAccount, AccountDisabled or SignInRefused. Everything else is
done here:

    redeem the code -> verify the identity -> on_login -> your response
                    \\-> any failure -> on_error(failure) -> your error response

Every failure becomes a SignInFailure with a stable `reason` (see Reason), a
message that is safe to show, and a suggested HTTP status (never 401, which
many frontends treat as "signed out"). The SDK logs each failure with its
cause; the launch code and keys are never logged.

FastAPI apps use add_sso() (fastapi_router.py), which runs this for you. Any
other Python app calls handle_redeem() from its own route:

    @app.post("/api/sso/login")                      # Flask
    def sso_redeem():
        return handle_redeem(sso, request.get_json(silent=True), on_login=login_by_email)
"""
from __future__ import annotations

import inspect
import logging
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional

from .launch import (
    Identity,
    LaunchError,
    Reason,
    describe_reason,
    run_in_thread,
)

logger = logging.getLogger("sso_client")


# =============================================================================
# Refusing a sign-in from on_login
# =============================================================================

class SignInRefused(Exception):
    """Raise from on_login to refuse the sign-in. Give your own `reason` (a
    stable upper-case word your frontend knows, e.g. "TRIAL_ENDED") and a
    `message` for the user; both are optional."""

    default_reason = Reason.SIGN_IN_REFUSED

    def __init__(self, message: Optional[str] = None, *, reason: Optional[str] = None,
                 status: Optional[int] = None, **extra: Any):
        self.reason = reason or self.default_reason
        default_status, default_message = describe_reason(self.reason)
        self.message = message or default_message
        self.status = status or default_status
        # More fields for your frontend, e.g. a support link. Must be JSON values.
        self.extra = extra
        super().__init__(self.message)


class NoAccount(SignInRefused):
    """Your app has no (active) account for this email."""
    default_reason = Reason.NO_ACCOUNT


class AccountDisabled(SignInRefused):
    """Your app has an account for this email, but it is switched off."""
    default_reason = Reason.ACCOUNT_DISABLED


# =============================================================================
# The failure your on_error receives
# =============================================================================

@dataclass(frozen=True)
class SignInFailure:
    """Why a sign-in or launch failed.

    reason   stable word for your frontend (Reason.*, or your own from SignInRefused)
    message  safe to show the user
    status   suggested HTTP status; never 401
    email    the person's email, once the SSO has verified it
    source   the app that sent them (sso_portal for the portal)
    code     the precise cause, for logs and support
    detail   what happened, for your logs only: never show it
    extra    fields from SignInRefused(..., **extra)
    """
    reason: str
    message: str
    status: int
    email: Optional[str] = None
    source: Optional[str] = None
    code: str = ""
    detail: str = ""
    extra: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        """The default error body: {"reason", "message", "email"?, ...extra}."""
        body: Dict[str, Any] = {"reason": self.reason, "message": self.message}
        if self.email:
            body["email"] = self.email
        body.update(self.extra or {})
        return body

    @classmethod
    def from_error(cls, exc: LaunchError, *, email: Optional[str] = None,
                   source: Optional[str] = None) -> "SignInFailure":
        return cls(reason=exc.reason, message=exc.user_message, status=exc.http_status,
                   email=email or getattr(exc, "email", None), source=source, code=exc.code,
                   detail=exc.message)

    @classmethod
    def from_refusal(cls, exc: SignInRefused, identity: Identity) -> "SignInFailure":
        return cls(reason=exc.reason, message=exc.message, status=exc.status, email=identity.email,
                   source=identity.source, code=exc.reason.lower(), detail=f"on_login refused: {exc.message}",
                   extra=exc.extra or None)

    @classmethod
    def server_error(cls, exc: BaseException, identity: Optional[Identity] = None) -> "SignInFailure":
        status, message = describe_reason(Reason.SERVER_ERROR)
        return cls(reason=Reason.SERVER_ERROR, message=message, status=status,
                   email=identity.email if identity else None, source=identity.source if identity else None,
                   code="server_error", detail=f"{exc.__class__.__name__}: {exc}")


def default_error(failure: SignInFailure):
    """What handle_redeem answers when you give no on_error: (body, status),
    which Flask returns as is."""
    return failure.to_dict(), failure.status


# =============================================================================
# Calling your functions, whatever their shape
# =============================================================================

def _wants_request(fn: Callable[..., Any], positional_before: int) -> bool:
    """Does `fn` take a request argument after its first `positional_before` ones?"""
    try:
        params = list(inspect.signature(fn).parameters.values())
    except (TypeError, ValueError):
        return True
    if any(p.kind == p.VAR_POSITIONAL for p in params):
        return True
    positional = [p for p in params if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)]
    return len(positional) > positional_before


def _call(fn: Callable[..., Any], first: Any, request: Any) -> Any:
    """fn(first, request) or fn(first): your on_login and on_error may take the
    request or not."""
    return fn(first, request) if _wants_request(fn, 1) else fn(first)


def _is_async(fn: Callable[..., Any]) -> bool:
    return inspect.iscoroutinefunction(fn) or inspect.iscoroutinefunction(getattr(fn, "__call__", None))


def _is_http_exception(exc: BaseException) -> bool:
    """Your framework's own HTTP errors (FastAPI/Starlette HTTPException,
    werkzeug's, Django's Http404...) are your answer: let them through."""
    names = {cls.__name__ for cls in type(exc).__mro__}
    return bool(names & {"HTTPException", "Http404", "PermissionDenied"})


def _log_failure(failure: SignInFailure, what: str) -> None:
    level = logging.ERROR if failure.reason in (Reason.SSO_UNAVAILABLE, Reason.SERVER_ERROR) else logging.WARNING
    logger.log(level, "sso %s failed: reason=%s code=%s email=%s source=%s: %s", what, failure.reason,
               failure.code or "-", failure.email or "-", failure.source or "-", failure.detail or failure.message)


def code_from(body: Any) -> Any:
    """The code from a request body: {"code": "..."}, or the code itself."""
    if isinstance(body, dict):
        return body.get("code")
    return body


# =============================================================================
# Sign-in: sync (Flask, Django, any WSGI app) and async (FastAPI, Starlette...)
# =============================================================================

def handle_redeem(
    client: Any,
    body_or_code: Any,
    *,
    on_login: Callable[..., Any],
    on_error: Optional[Callable[..., Any]] = None,
    request: Any = None,
) -> Any:
    """Sign a user in from the landing page's request.

    client        your LaunchClient (or the one add_sso / LazyLaunchClient made)
    body_or_code  the request's JSON body {"code": "..."}, or the code
    on_login      on_login(identity[, request]) -> your login response;
                  raise NoAccount / AccountDisabled / SignInRefused to refuse
    on_error      on_error(failure[, request]) -> your error response;
                  default: (failure.to_dict(), failure.status)
    """
    on_error = on_error or default_error
    try:
        identity = client.redeem(code_from(body_or_code))
    except LaunchError as exc:
        return _fail(on_error, SignInFailure.from_error(exc), request)
    try:
        result = _call(on_login, identity, request)
    except SignInRefused as exc:
        return _fail(on_error, SignInFailure.from_refusal(exc, identity), request)
    except Exception as exc:
        if _is_http_exception(exc):
            raise
        logger.exception("sso sign-in: on_login raised for %s", identity.email)
        return _fail(on_error, SignInFailure.server_error(exc, identity), request)
    if inspect.isawaitable(result):
        _discard(result)
        raise TypeError("on_login is async: use ahandle_redeem (or add_sso) instead of handle_redeem")
    logger.info("sso sign-in: %s via %s", identity.email, identity.source)
    return result


async def ahandle_redeem(
    client: Any,
    body_or_code: Any,
    *,
    on_login: Callable[..., Any],
    on_error: Optional[Callable[..., Any]] = None,
    request: Any = None,
) -> Any:
    """handle_redeem for async apps. on_login and on_error may be async or
    plain; plain ones run in a worker thread, so blocking database code never
    stalls the event loop."""
    on_error = on_error or default_error
    try:
        identity = await client.aredeem(code_from(body_or_code))
    except LaunchError as exc:
        return await _afail(on_error, SignInFailure.from_error(exc), request)
    try:
        result = await _acall(on_login, identity, request)
    except SignInRefused as exc:
        return await _afail(on_error, SignInFailure.from_refusal(exc, identity), request)
    except Exception as exc:
        if _is_http_exception(exc):
            raise
        logger.exception("sso sign-in: on_login raised for %s", identity.email)
        return await _afail(on_error, SignInFailure.server_error(exc, identity), request)
    logger.info("sso sign-in: %s via %s", identity.email, identity.source)
    return result


# =============================================================================
# Launch: open another app as the signed-in user
# =============================================================================

def handle_launch(
    client: Any,
    target: Any,
    email: str,
    context: Optional[Dict[str, Any]] = None,
    *,
    on_error: Optional[Callable[..., Any]] = None,
    request: Any = None,
) -> Any:
    """{"launch_url", "expires_in"} for opening `target` as `email`, or
    on_error(failure) when that isn't possible. Your frontend opens launch_url
    in a new tab."""
    on_error = on_error or default_error
    try:
        result = client.create_launch(target, email, context)
    except LaunchError as exc:
        return _fail(on_error, SignInFailure.from_error(exc, email=email, source=_client_id(client)), request,
                     what=f"launch to {target}")
    return {"launch_url": result.launch_url, "expires_in": result.expires_in}


async def ahandle_launch(
    client: Any,
    target: Any,
    email: str,
    context: Optional[Dict[str, Any]] = None,
    *,
    on_error: Optional[Callable[..., Any]] = None,
    request: Any = None,
) -> Any:
    """handle_launch for async apps."""
    on_error = on_error or default_error
    try:
        result = await client.acreate_launch(target, email, context)
    except LaunchError as exc:
        return await _afail(on_error, SignInFailure.from_error(exc, email=email, source=_client_id(client)),
                            request, what=f"launch to {target}")
    return {"launch_url": result.launch_url, "expires_in": result.expires_in}


# =============================================================================
# Helpers
# =============================================================================

def _client_id(client: Any) -> Optional[str]:
    try:
        return getattr(client, "client_id", None)
    except LaunchError:
        return None


def _discard(awaitable: Any) -> None:
    """Close a coroutine we won't await, so Python doesn't warn about it too."""
    close = getattr(awaitable, "close", None)
    if callable(close):
        close()


def _fail(on_error: Callable[..., Any], failure: SignInFailure, request: Any, what: str = "sign-in") -> Any:
    _log_failure(failure, what)
    result = _call(on_error, failure, request)
    if inspect.isawaitable(result):
        _discard(result)
        raise TypeError("on_error is async: use the async handlers (or add_sso)")
    return result


async def _afail(on_error: Callable[..., Any], failure: SignInFailure, request: Any,
                 what: str = "sign-in") -> Any:
    _log_failure(failure, what)
    return await _acall(on_error, failure, request)


async def _acall(fn: Callable[..., Any], first: Any, request: Any) -> Any:
    if _is_async(fn):
        return await _call(fn, first, request)
    result = await run_in_thread(_call, fn, first, request)
    if inspect.isawaitable(result):  # a plain function that returned a coroutine
        result = await result
    return result

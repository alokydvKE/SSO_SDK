"""FastAPI in one call: add_sso(app, on_login=...).

    from sso_client import add_sso, NoAccount

    async def login_by_email(identity):              # async or plain, request optional
        user = await users.find_active(identity.email)
        if not user:
            raise NoAccount()
        return await make_session(user)               # what your /login returns

    add_sso(app, on_login=login_by_email, prefix="/api")

That mounts POST /api/sso/login (other apps and the portal open yours) and,
with current_user_email=..., POST /api/sso/open (yours opens others). The
sign-in flow itself is in signin.py.
"""
from __future__ import annotations

import os
from typing import Any, Callable, Dict, Mapping, Optional

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from starlette.responses import Response

from .launch import (
    LaunchClient,
    LaunchConfigError,
    LaunchRejected,
    LazyLaunchClient,
    config_value,
    load_env_file,
    logger,
)
from .signin import (
    SignInFailure,
    _acall,
    _afail,
    _client_id,
    _wants_request,
    ahandle_launch,
    ahandle_redeem,
)

_CODE_BODY = {
    "requestBody": {
        "required": True,
        "content": {"application/json": {"schema": {
            "type": "object", "required": ["code"],
            "properties": {"code": {"type": "string", "description": "The one-time code from the landing page's URL"}},
        }}},
    },
}
_LAUNCH_BODY = {
    "requestBody": {
        "required": True,
        "content": {"application/json": {"schema": {
            "type": "object", "required": ["target"],
            "properties": {
                "target": {"type": "string", "description": "client_id of the app to open"},
                "context": {"type": "object", "description": "Data for the target app (untrusted there)"},
            },
        }}},
    },
}


def json_error(failure: SignInFailure) -> Response:
    """The default error response: failure.to_dict() with failure.status."""
    return JSONResponse(failure.to_dict(), status_code=failure.status)


async def _json_body(request: Request) -> Dict[str, Any]:
    try:
        body = await request.json()
    except Exception:  # empty or not JSON: treated as a missing code / target
        return {}
    return body if isinstance(body, dict) else {}


def create_launch_redeem_router(
    client: Any,
    on_login: Callable[..., Any],
    *,
    path: str = "/sso/login",
    prefix: str = "",
    on_error: Optional[Callable[..., Any]] = None,
) -> APIRouter:
    """Target side, as one public POST endpoint: the landing page posts
    {"code": "..."} and gets your on_login's response, or on_error's."""
    router = APIRouter(prefix=prefix)

    @router.post(path, openapi_extra=_CODE_BODY, summary="Sign in with a launch code (SSO)")
    async def redeem_launch_code(request: Request):
        return await ahandle_redeem(client, await _json_body(request), on_login=on_login,
                                    on_error=on_error or json_error, request=request)

    return router


def create_launch_router(
    client: Any,
    current_user_email: Callable[..., Any],
    *,
    path: str = "/sso/open",
    prefix: str = "",
    on_error: Optional[Callable[..., Any]] = None,
    launch_context: Optional[Callable[..., Any]] = None,
    targets: Optional[Mapping[str, str]] = None,
) -> APIRouter:
    """Source side, as one POST endpoint behind your login: the frontend posts
    {"target": "<client_id>", "context": {...}} and opens the returned
    launch_url in a new tab.

    current_user_email  a FastAPI dependency returning the signed-in user's email
                        (it rejects anonymous callers, like your other routes)
    launch_context      optional launch_context(target, context_from_browser[, request])
                        -> the context to send; build it on the server (from your
                        database) instead of trusting the browser's
    targets             optional {name: client_id}: the browser sends a name, the
                        server picks the app; any other name is refused
                        (404 UNKNOWN_TARGET). launch_context gets the name.
    """
    router = APIRouter(prefix=prefix)

    @router.post(path, openapi_extra=_LAUNCH_BODY, summary="Open another app signed in (SSO)")
    async def launch_app(request: Request, email: str = Depends(current_user_email)):
        body = await _json_body(request)
        target, context = body.get("target"), body.get("context")
        client_id = target
        if targets is not None:
            client_id = targets.get(target) if isinstance(target, str) else None
            if client_id is None:
                refused = LaunchRejected(f"{target!r} is not one of this app's targets", code="unknown_target")
                return await _afail(on_error or json_error,
                                    SignInFailure.from_error(refused, email=email, source=_client_id(client)),
                                    request, what=f"launch to {target}")
        if launch_context is not None:
            context = await _acall(_TargetFirst(launch_context, target), context, request)
        return await ahandle_launch(client, client_id, email, context,
                                    on_error=on_error or json_error, request=request)

    return router


class _TargetFirst:
    """launch_context(target, context[, request]) in the (first[, request])
    shape the shared helpers call."""

    def __init__(self, fn: Callable[..., Any], target: Any):
        self.fn, self.target = fn, target
        self.takes_request = _wants_request(fn, 2)

    def __call__(self, context: Any, request: Any = None) -> Any:
        if self.takes_request:
            return self.fn(self.target, context, request)
        return self.fn(self.target, context)


def add_sso(
    app: Any,
    on_login: Optional[Callable[..., Any]] = None,
    *,
    current_user_email: Optional[Callable[..., Any]] = None,
    on_error: Optional[Callable[..., Any]] = None,
    launch_context: Optional[Callable[..., Any]] = None,
    settings: Any = None,
    env_file: str = ".env",
    client: Optional[LaunchClient] = None,
    prefix: str = "",
    redeem_path: str = "/sso/login",
    launch_path: str = "/sso/open",
    require_verified_email: Optional[bool] = None,
    required: bool = False,
    targets: Optional[Mapping[str, str]] = None,
) -> Any:
    """Everything a FastAPI app needs for SSO, in one call.

    on_login            on_login(identity[, request]) -> what your /login returns.
                        Async or plain. Raise NoAccount / AccountDisabled /
                        SignInRefused to refuse. Mounts POST {prefix}{redeem_path}.
    current_user_email  a dependency returning the signed-in user's email.
                        Mounts POST {prefix}{launch_path}, to open other apps.
    on_error            on_error(failure[, request]) -> your error response, for
                        apps with their own response format. Default: JSON
                        {"reason", "message", "email"?} with failure.status (never 401).
    launch_context      see create_launch_router.
    settings            where the SSO_* settings are: a dict or any object with
                        attributes (your settings class, a config module).
                        Default: the SSO_* lines of `env_file`, then os.environ.
    client              a LaunchClient you built yourself (instead of settings).
    require_verified_email  refuse people who haven't confirmed their email with
                        the SSO (default: SSO_REQUIRE_VERIFIED_EMAIL, else off).
    required            True: refuse to start when SSO isn't set up. Default:
                        start anyway, log the problem, and answer SSO_UNAVAILABLE.
    targets             {name: client_id} of the apps /sso/open may open; the
                        browser sends the name. Default: one SSO_TARGET_<NAME>
                        setting per app (SSO_TARGET_INSIGNAI=insignai_staging
                        -> "insignai"); none set = the browser sends the client_id.

    Returns the client (a LazyLaunchClient unless you passed one), for calling
    `await sso.alaunch_url(...)` from your own routes.
    """
    if on_login is None and current_user_email is None:
        raise TypeError("add_sso() needs on_login, current_user_email, or both")

    if client is None:
        overrides = {} if require_verified_email is None else {"require_verified_email": require_verified_email}
        if settings is None:
            load_env_file(env_file)

        def build() -> LaunchClient:
            return LaunchClient.from_config(settings, **overrides)

        client = LazyLaunchClient(build)
        problem = client.check()
        if problem and required:
            raise LaunchConfigError(f"SSO is not set up: {problem}", code="config_missing")
    if not isinstance(client, LazyLaunchClient) or client.problem is None:
        logger.info("sso_client: SSO is on for %s", client.client_id)

    if on_login is not None:
        app.include_router(create_launch_redeem_router(
            client, on_login, path=redeem_path, prefix=prefix, on_error=on_error))
    if current_user_email is not None:
        if targets is None:
            targets = _targets_setting(os.environ if settings is None else settings)
        app.include_router(create_launch_router(
            client, current_user_email, path=launch_path, prefix=prefix, on_error=on_error,
            launch_context=launch_context, targets=targets))
    return client


def _targets_setting(source: Any) -> Optional[Dict[str, str]]:
    """One SSO_TARGET_<NAME> setting per app: SSO_TARGET_INSIGNAI=insignai_staging
    -> {"insignai": "insignai_staging"}. None when there are none."""
    prefix = "SSO_TARGET_"
    keys = source.keys() if isinstance(source, Mapping) else dir(source)
    targets: Dict[str, str] = {}
    for key in keys:
        if not isinstance(key, str) or not key.upper().startswith(prefix):
            continue
        name, client_id = key[len(prefix):].lower(), config_value(source, key)
        if name and client_id:
            targets[name] = client_id.strip()
    return targets or None

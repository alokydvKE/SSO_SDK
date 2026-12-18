"""sso-client: sign users in from the SSO, and open other apps signed in.

Cookie-free and server to server. After `sso-client setup`, in a FastAPI app:

    from sso_client import add_sso, NoAccount

    async def login_by_email(identity):
        user = await find_active_user(identity.email)
        if not user:
            raise NoAccount()
        return await make_session(user)          # what your /login returns

    sso = add_sso(app, on_login=login_by_email, prefix="/api")

Any other Python app (Flask, Django, ...):

    from sso_client import LaunchClient, handle_redeem, load_env_file

    load_env_file()                               # SSO_* lines of ./.env
    sso = LaunchClient.from_config()              # or from_config(your_settings)
    handle_redeem(sso, request_json, on_login=login_by_email)       # your /sso/login route
    url = sso.launch_url(target="insignai", email=user_email)       # open another app
"""
from .launch import (
    REASONS,
    EmailNotVerified,
    Identity,
    InvalidLaunchCode,
    LaunchClient,
    LaunchConfigError,
    LaunchError,
    LaunchRejected,
    LaunchResult,
    LazyLaunchClient,
    OrchestratorUnavailable,
    Reason,
    config_value,
    describe_reason,
    load_env_file,
)
from .signin import (
    AccountDisabled,
    NoAccount,
    SignInFailure,
    SignInRefused,
    ahandle_launch,
    ahandle_redeem,
    default_error,
    handle_launch,
    handle_redeem,
)

__version__ = "0.6.0"

__all__ = [
    # FastAPI (imported on first use)
    "add_sso",
    "create_launch_redeem_router",
    "create_launch_router",
    "json_error",
    # The client
    "LaunchClient",
    "LazyLaunchClient",
    "LaunchResult",
    "Identity",
    "load_env_file",
    "config_value",
    # Any framework
    "handle_redeem",
    "ahandle_redeem",
    "handle_launch",
    "ahandle_launch",
    "default_error",
    "SignInFailure",
    "SignInRefused",
    "NoAccount",
    "AccountDisabled",
    # Reasons and errors
    "Reason",
    "REASONS",
    "describe_reason",
    "LaunchError",
    "LaunchConfigError",
    "LaunchRejected",
    "InvalidLaunchCode",
    "EmailNotVerified",
    "OrchestratorUnavailable",
]

_FASTAPI_NAMES = ("add_sso", "create_launch_redeem_router", "create_launch_router", "json_error")


def __getattr__(name):
    # The FastAPI helpers are imported lazily so the client works in apps that
    # don't have FastAPI installed.
    if name in _FASTAPI_NAMES:
        from . import fastapi_router
        return getattr(fastapi_router, name)
    raise AttributeError(f"module 'sso_client' has no attribute {name!r}")

"""Cookie-free app launch: open another app with the user already signed in.

Two calls, both made from your BACKEND (never the browser):

    source app:  url = client.launch_url(target="insignai", email=user_email,
                                         context={"action": "..."})
                 -> give `url` to your frontend, which opens it in a new tab.

    target app:  identity = client.redeem(code)      # code from your landing page
                 -> Identity(email, source, context); sign `identity.email` in
                    with your app's normal session.

Async apps call `await client.alaunch_url(...)` and `await client.aredeem(code)`.

The launch code is single use, valid for about a minute, and travels in the URL
fragment. Both calls authenticate your app to the orchestrator with a short JWT
signed by your private key; the orchestrator's answer to redeem() is an RS256
identity token, verified here against the orchestrator's public key before any
of it is trusted. Users are identified by email only.

Every error is a LaunchError with a stable `.reason` (see Reason), a
`.user_message` that is safe to show, and a suggested `.http_status`. Its
`.message` is for your logs only.
"""
from __future__ import annotations

import asyncio
import contextvars
import functools
import logging
import os
import pathlib
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Mapping, Optional, Tuple
from urllib.parse import urlsplit

import httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

logger = logging.getLogger("sso_client")

DEFAULT_TIMEOUT_SECONDS = 10.0
ASSERTION_TTL_SECONDS = 300
CLOCK_LEEWAY_SECONDS = 30
# The orchestrator's keys are fetched again, at most this often, when a token
# is signed with a key we don't know yet (the orchestrator changed keys).
KEY_REFRESH_MIN_SECONDS = 10
MIN_RSA_KEY_BITS = 2048
LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

_CLIENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")
_CODE_RE = re.compile(r"^[A-Za-z0-9_-]{20,200}$")


# =============================================================================
# Reasons: what went wrong, in words your frontend can switch on
# =============================================================================

class Reason:
    """Stable reasons for a failed sign-in or launch. Your landing page picks
    what to show from these; they never change between SDK versions."""
    # Sign-in (the landing page's redeem call)
    INVALID_CODE = "INVALID_CODE"              # link expired, already used, or broken
    NO_ACCOUNT = "NO_ACCOUNT"                  # your app has no account for this email
    ACCOUNT_DISABLED = "ACCOUNT_DISABLED"      # your app's account for this email is off
    EMAIL_NOT_VERIFIED = "EMAIL_NOT_VERIFIED"  # the person hasn't confirmed their email with the SSO
    SIGN_IN_REFUSED = "SIGN_IN_REFUSED"        # your app refused for its own reason
    # Both
    ACCESS_DENIED = "ACCESS_DENIED"            # the SSO says this person may not open the app
    SSO_REJECTED = "SSO_REJECTED"              # the SSO's answer didn't pass verification
    SSO_UNAVAILABLE = "SSO_UNAVAILABLE"        # SSO down, unreachable, or not set up on this server
    SERVER_ERROR = "SERVER_ERROR"              # your sign-in code raised an error
    # Launch (opening another app)
    SOURCE_NOT_ALLOWED = "SOURCE_NOT_ALLOWED"  # the target app doesn't accept users from this app
    UNKNOWN_TARGET = "UNKNOWN_TARGET"          # no such app, or it's switched off
    TARGET_NOT_LAUNCHABLE = "TARGET_NOT_LAUNCHABLE"  # the target app has no landing page set up
    INVALID_REQUEST = "INVALID_REQUEST"        # bad target, email or context


# reason -> (suggested HTTP status, message that is safe to show the user).
# No reason uses 401: many frontends treat any 401 as "signed out".
REASONS: Dict[str, Tuple[int, str]] = {
    Reason.INVALID_CODE: (400, "This sign-in link has expired or was already used. Go back and open the app again."),
    Reason.NO_ACCOUNT: (404, "There's no account for this email in this app yet. Ask your admin to add you."),
    Reason.ACCOUNT_DISABLED: (403, "Your account in this app is switched off. Ask your admin."),
    Reason.EMAIL_NOT_VERIFIED: (403, "Confirm your email first: use the link in your invite email, then try again."),
    Reason.SIGN_IN_REFUSED: (403, "You can't sign in to this app right now. Ask your admin."),
    Reason.ACCESS_DENIED: (403, "You don't have access to this app. Ask your admin."),
    Reason.SSO_REJECTED: (403, "We couldn't verify this sign-in. Please sign in with your password."),
    Reason.SSO_UNAVAILABLE: (503, "Single sign-on isn't available right now. Try again in a moment, "
                                  "or sign in with your password."),
    Reason.SERVER_ERROR: (500, "Something went wrong while signing you in. Please try again."),
    Reason.SOURCE_NOT_ALLOWED: (403, "This app isn't allowed to open that app. Ask your admin."),
    Reason.UNKNOWN_TARGET: (404, "That app isn't available."),
    Reason.TARGET_NOT_LAUNCHABLE: (409, "That app can't be opened this way yet. Ask your admin."),
    Reason.INVALID_REQUEST: (422, "That request isn't valid."),
}

# The orchestrator's and the SDK's error codes, by reason.
_CODE_REASONS: Dict[str, str] = {
    "invalid_or_expired_code": Reason.INVALID_CODE,
    "access_denied": Reason.ACCESS_DENIED,
    "email_not_verified": Reason.EMAIL_NOT_VERIFIED,
    "source_not_allowed": Reason.SOURCE_NOT_ALLOWED,
    "unknown_target": Reason.UNKNOWN_TARGET,
    "target_not_launchable": Reason.TARGET_NOT_LAUNCHABLE,
    "invalid_target": Reason.INVALID_REQUEST,
    "invalid_email": Reason.INVALID_REQUEST,
    "invalid_context": Reason.INVALID_REQUEST,
    "context_too_large": Reason.INVALID_REQUEST,
    "invalid_request": Reason.INVALID_REQUEST,
    "invalid_identity_token": Reason.SSO_REJECTED,
    # Our app isn't accepted by the orchestrator: a setup problem, not the user's.
    "invalid_client": Reason.SSO_UNAVAILABLE,
    "assertion_replayed": Reason.SSO_UNAVAILABLE,
    "signing_unavailable": Reason.SSO_UNAVAILABLE,
}


def describe_reason(reason: str) -> Tuple[int, str]:
    """(suggested HTTP status, user message) for a reason; unknown reasons, such
    as your own, get 403 and a general message."""
    return REASONS.get(reason, REASONS[Reason.SIGN_IN_REFUSED])


# =============================================================================
# Results and errors
# =============================================================================

@dataclass(frozen=True)
class LaunchResult:
    launch_url: str
    expires_in: int


@dataclass(frozen=True)
class Identity:
    """Who the orchestrator says the user is. `email` is lower-case.

    `context` comes from the app that opened yours: treat it as untrusted input.
    """
    email: str
    source: str
    context: Dict[str, Any] = field(default_factory=dict)
    claims: Dict[str, Any] = field(default_factory=dict, repr=False)

    @property
    def email_verified(self) -> Optional[bool]:
        """True when the person proved to the SSO that the email is theirs;
        None when the orchestrator doesn't say (older orchestrators)."""
        value = self.claims.get("email_verified")
        return value if isinstance(value, bool) else None

    @property
    def org_id(self) -> Optional[str]:
        """The person's organization in the SSO, when they have an SSO account."""
        return self._text("org_id")

    @property
    def org_name(self) -> Optional[str]:
        return self._text("org_name")

    @property
    def org_role(self) -> Optional[str]:
        """The name of the person's role in their SSO organization."""
        return self._text("org_role")

    def _text(self, claim: str) -> Optional[str]:
        value = self.claims.get(claim)
        return value if isinstance(value, str) and value else None


class LaunchError(Exception):
    """Base class. `code` is the precise machine-readable cause (for logs and
    support), `reason` the stable category your frontend switches on."""

    default_reason = Reason.SSO_REJECTED

    def __init__(self, message: str, *, code: str = "launch_error", status: Optional[int] = None,
                 reason: Optional[str] = None):
        super().__init__(message)
        self.message = message
        self.code = code
        self.status = status
        self._reason = reason

    @property
    def reason(self) -> str:
        return self._reason or _CODE_REASONS.get(self.code) or self.default_reason

    @property
    def http_status(self) -> int:
        """Suggested status for your own response (never 401)."""
        return describe_reason(self.reason)[0]

    @property
    def user_message(self) -> str:
        """Safe to show the user. `message` is for your logs only."""
        return describe_reason(self.reason)[1]


class LaunchConfigError(LaunchError):
    """The client is missing configuration (keys, endpoints) or it is invalid."""
    default_reason = Reason.SSO_UNAVAILABLE


class LaunchRejected(LaunchError):
    """The orchestrator refused the request (4xx), or its answer didn't verify."""


class InvalidLaunchCode(LaunchRejected):
    """The code is malformed, expired, already used, or meant for another app."""
    default_reason = Reason.INVALID_CODE


class EmailNotVerified(LaunchRejected):
    """require_verified_email is on and the person hasn't confirmed their email.
    `email` is theirs (verified by the SSO), for your landing page to show."""
    default_reason = Reason.EMAIL_NOT_VERIFIED

    def __init__(self, message: str, *, email: Optional[str] = None, **kwargs: Any):
        super().__init__(message, **kwargs)
        self.email = email


class OrchestratorUnavailable(LaunchError):
    """Network error, timeout or 5xx from the orchestrator. Safe to retry later."""
    default_reason = Reason.SSO_UNAVAILABLE


# =============================================================================
# Settings
# =============================================================================

_TRUE = {"1", "true", "yes", "on"}


def _flag(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in _TRUE if value is not None else False


def config_value(source: Any, name: str) -> Optional[str]:
    """`name` from your settings: a dict (or os.environ), or any object with
    attributes (a settings class, a config module). The exact name is tried
    first, then lower-case. Empty values count as unset; pydantic SecretStr
    values are unwrapped."""
    for key in (name, name.lower()):
        if isinstance(source, Mapping):
            value = source.get(key)
        else:
            value = getattr(source, key, None)
        if value is None:
            continue
        if hasattr(value, "get_secret_value"):
            value = value.get_secret_value()
        text = str(value).strip()
        if text:
            return text
    return None


def _env_file_values(env_path: pathlib.Path) -> Dict[str, str]:
    """The SSO_* settings of a .env file, with surrounding quotes and trailing
    ` # comments` (after unquoted values) removed."""
    values: Dict[str, str] = {}
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line.startswith("export "):
            line = line[len("export "):].lstrip()
        if not line.startswith("SSO_") or "=" not in line:
            continue
        key, value = (part.strip() for part in line.split("=", 1))
        if value[:1] in ("'", '"'):
            end = value.find(value[0], 1)  # KEY="value"  # a comment
            if end > 0:
                value = value[1:end]
        else:
            value = re.split(r"\s#", value, maxsplit=1)[0].rstrip()  # KEY=value  # a comment
        values.setdefault(key, value)
    return values


def load_env_file(path: str = ".env") -> bool:
    """Put the SSO_* lines of a .env file (as written by `sso-client setup`) into
    os.environ, without overriding variables that are already set.

    Relative *_PATH values are resolved against the file's folder, so the app
    can be started from any working directory. Returns False if there is no file.
    """
    env_path = pathlib.Path(path).expanduser()
    if not env_path.is_file():
        return False
    for key, value in _env_file_values(env_path).items():
        if key.endswith("_PATH") and value and not pathlib.Path(value).expanduser().is_absolute():
            value = str((env_path.parent / value).resolve())
        os.environ.setdefault(key, value)
    return True


def _read_file(path: Optional[str], what: str) -> str:
    if not path:
        return ""
    try:
        return pathlib.Path(path).expanduser().read_text(encoding="utf-8")
    except OSError as exc:
        raise LaunchConfigError(f"Could not read the {what} file {path}: {exc.strerror or exc}",
                                code="config_key_file") from exc


def _endpoint(base: Optional[str], path: str) -> Optional[str]:
    return f"{base.rstrip('/')}/{path}" if base else None


def _pem_text(value: str) -> str:
    """A PEM as it may arrive from a host's settings: one line with literal \\n,
    in quotes, with Windows line ends."""
    text = (value or "").strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        text = text[1:-1]
    return text.replace("\\n", "\n").replace("\r\n", "\n").strip()


def _load_private_key(pem: str):
    if not pem:
        raise LaunchConfigError(
            "No private key: set SSO_CLIENT_PRIVATE_KEY_PATH or SSO_CLIENT_PRIVATE_KEY "
            "(sso-client setup writes one)", code="config_private_key")
    try:
        key = serialization.load_pem_private_key(pem.encode("utf-8"), password=None)
    except (ValueError, TypeError):
        # Never echo the key: it is a secret, even when malformed.
        raise LaunchConfigError("The private key is not a valid unencrypted PEM private key",
                                code="config_private_key") from None
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < MIN_RSA_KEY_BITS:
        raise LaunchConfigError(f"The private key must be RSA, at least {MIN_RSA_KEY_BITS} bits",
                                code="config_private_key")
    return key


def _load_public_key(pem: str):
    try:
        key = serialization.load_pem_public_key(_pem_text(pem).encode("utf-8"))
    except (ValueError, TypeError):
        raise LaunchConfigError("The orchestrator public key is not a valid PEM public key",
                                code="config_public_key") from None
    if not isinstance(key, rsa.RSAPublicKey):
        raise LaunchConfigError("The orchestrator public key must be RSA", code="config_public_key")
    return key


def _check_url(name: str, url: Optional[str], allow_http: bool) -> None:
    """https, except on this machine (localhost) or when allow_http is set for a
    private network. Keys and identities must never travel in clear text."""
    if not url:
        return
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if not host or parts.scheme not in ("https", "http"):
        raise LaunchConfigError(f"{name} must be an absolute https URL, got {url!r}", code="config_url")
    if parts.scheme == "http" and host not in LOCAL_HOSTS and not allow_http:
        raise LaunchConfigError(
            f"{name} must use https ({url}). http is only allowed for localhost, or on a private "
            "network with SSO_ALLOW_HTTP=true", code="config_insecure_url")


def run_in_thread(fn: Callable[..., Any], *args: Any, **kwargs: Any):
    """Run a blocking call in a worker thread, keeping the caller's context
    variables (request ids for logs). Returns an awaitable."""
    loop = asyncio.get_running_loop()
    ctx = contextvars.copy_context()
    return loop.run_in_executor(None, functools.partial(ctx.run, fn, *args, **kwargs))


# =============================================================================
# Client
# =============================================================================

class LaunchClient:
    """Talks to the orchestrator's /sso/launch and /sso/redeem endpoints.

    Build it once and reuse it: it keeps one HTTP client (connections aren't
    kept open between calls, since a launch code can't be retried) and the
    orchestrator's public keys. It is safe to share between threads.
    """

    def __init__(
        self,
        *,
        client_id: str,
        private_key: str,
        launch_endpoint: Optional[str] = None,
        redeem_endpoint: Optional[str] = None,
        orchestrator_public_key: str = "",
        config_uri: Optional[str] = None,
        jwks_uri: Optional[str] = None,
        audience: str = "orchestrator",
        orchestrator_issuer: str = "orchestrator",
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        http_client: Optional[httpx.Client] = None,
        require_verified_email: bool = False,
        allow_http: bool = False,
    ):
        if not isinstance(client_id, str) or not client_id:
            raise LaunchConfigError("SSO_CLIENT_ID is not set", code="config_client_id")
        if not _CLIENT_ID_RE.match(client_id):
            raise LaunchConfigError("SSO_CLIENT_ID may use letters, digits, '_', '.' and '-' only",
                                    code="config_client_id")
        if not launch_endpoint and not redeem_endpoint:
            raise LaunchConfigError("Set SSO_ORCHESTRATOR_URL (or the launch and redeem endpoints)",
                                    code="config_endpoints")
        self.allow_http = bool(allow_http)
        for name, url in (("the launch endpoint", launch_endpoint), ("the redeem endpoint", redeem_endpoint),
                          ("SSO_CONFIG_URI", config_uri), ("SSO_JWKS_URI", jwks_uri)):
            _check_url(name, url, self.allow_http)
        self._signing_key = _load_private_key(_pem_text(private_key))

        self.client_id = client_id
        self.launch_endpoint = launch_endpoint
        self.redeem_endpoint = redeem_endpoint
        # Pinned: when set, only this key is trusted. Otherwise the keys are
        # fetched from the orchestrator (over https) on the first redeem.
        self._pinned_key = _load_public_key(orchestrator_public_key) if orchestrator_public_key else None
        self.config_uri = config_uri
        self.jwks_uri = jwks_uri
        self._keys: Optional[Dict[Optional[str], Any]] = None
        self._keys_at = 0.0
        self._key_lock = threading.Lock()
        self.audience = audience
        self.orchestrator_issuer = orchestrator_issuer
        self.timeout = timeout
        self.require_verified_email = bool(require_verified_email)
        self._http = http_client
        self._owns_http = http_client is None
        self._http_lock = threading.Lock()
        if self.allow_http:
            logger.warning("sso_client: http is allowed for non-local orchestrator URLs (SSO_ALLOW_HTTP); "
                           "use it only on a private network")

    def __repr__(self) -> str:  # never show key material
        return f"LaunchClient(client_id={self.client_id!r}, launch={self.launch_endpoint!r}, redeem={self.redeem_endpoint!r})"

    # ---- construction helpers ----

    @classmethod
    def from_settings(
        cls,
        *,
        client_id: str,
        private_key_path: Optional[str] = None,
        private_key: Optional[str] = None,
        orchestrator_url: Optional[str] = None,
        launch_endpoint: Optional[str] = None,
        redeem_endpoint: Optional[str] = None,
        orchestrator_public_key_path: Optional[str] = None,
        orchestrator_public_key: Optional[str] = None,
        **kwargs,
    ) -> "LaunchClient":
        """Build from plain values. `orchestrator_url` is the orchestrator's base
        URL including its root path, such as https://sso.example.com/auth_orchestrator;
        every endpoint is derived from it."""
        key = private_key or _read_file(private_key_path, "private key")
        public = orchestrator_public_key or _read_file(orchestrator_public_key_path, "orchestrator public key")
        if not kwargs.get("config_uri"):
            kwargs["config_uri"] = _endpoint(orchestrator_url, "sso/config")
        return cls(
            client_id=client_id,
            private_key=key,
            launch_endpoint=launch_endpoint or _endpoint(orchestrator_url, "sso/launch"),
            redeem_endpoint=redeem_endpoint or _endpoint(orchestrator_url, "sso/redeem"),
            orchestrator_public_key=public,
            **kwargs,
        )

    @classmethod
    def from_config(cls, source: Any = None, **overrides) -> "LaunchClient":
        """Build from your app's own settings: a dict, os.environ (the default),
        or any object with attributes (a pydantic settings class, a config
        module). Reads:

          SSO_CLIENT_ID                    required
          SSO_CLIENT_PRIVATE_KEY_PATH      or SSO_CLIENT_PRIVATE_KEY (the PEM text)
          SSO_ORCHESTRATOR_URL             or SSO_LAUNCH_ENDPOINT / SSO_REDEEM_ENDPOINT / SSO_CONFIG_URI
          SSO_ORCHESTRATOR_PUBLIC_KEY_PATH optional: pin the orchestrator's key (or SSO_ORCHESTRATOR_PUBLIC_KEY)
          SSO_REQUIRE_VERIFIED_EMAIL       optional: true = refuse people who haven't confirmed their email
          SSO_ALLOW_HTTP                   optional: true = allow http to a non-local orchestrator
          SSO_AUDIENCE, SSO_ORCHESTRATOR_ISSUER, SSO_JWKS_URI, SSO_HTTP_TIMEOUT_SECONDS  optional

        Keyword arguments override what the source says."""
        src = os.environ if source is None else source

        def get(name: str) -> Optional[str]:
            return config_value(src, name)

        values: Dict[str, Any] = dict(
            client_id=get("SSO_CLIENT_ID") or "",
            private_key_path=get("SSO_CLIENT_PRIVATE_KEY_PATH"),
            private_key=get("SSO_CLIENT_PRIVATE_KEY"),
            orchestrator_url=get("SSO_ORCHESTRATOR_URL"),
            launch_endpoint=get("SSO_LAUNCH_ENDPOINT"),
            redeem_endpoint=get("SSO_REDEEM_ENDPOINT"),
            orchestrator_public_key_path=get("SSO_ORCHESTRATOR_PUBLIC_KEY_PATH"),
            orchestrator_public_key=get("SSO_ORCHESTRATOR_PUBLIC_KEY"),
            config_uri=get("SSO_CONFIG_URI"),
            jwks_uri=get("SSO_JWKS_URI"),
            audience=get("SSO_AUDIENCE") or "orchestrator",
            orchestrator_issuer=get("SSO_ORCHESTRATOR_ISSUER") or "orchestrator",
            require_verified_email=_flag(get("SSO_REQUIRE_VERIFIED_EMAIL")),
            allow_http=_flag(get("SSO_ALLOW_HTTP")),
        )
        timeout = get("SSO_HTTP_TIMEOUT_SECONDS")
        if timeout:
            try:
                values["timeout"] = float(timeout)
            except ValueError:
                raise LaunchConfigError("SSO_HTTP_TIMEOUT_SECONDS must be a number", code="config_timeout")
        values.update(overrides)
        return cls.from_settings(**values)

    @classmethod
    def from_env(cls, **overrides) -> "LaunchClient":
        """from_config(os.environ). Call load_env_file() first to read a .env file."""
        return cls.from_config(None, **overrides)

    # ---- lifecycle ----

    def _http_client(self) -> httpx.Client:
        if self._http is None:
            with self._http_lock:
                if self._http is None:
                    # One client for the process: building one per request loads
                    # the TLS certificates every time and stalls busy servers.
                    # No keep-alive: a launch code is single use, so a request must
                    # never go out on a connection the server may have closed.
                    self._http = httpx.Client(
                        timeout=self.timeout, limits=httpx.Limits(max_keepalive_connections=0),
                    )
        return self._http

    def close(self) -> None:
        """Close the HTTP client this LaunchClient made (not one you passed in)."""
        if self._owns_http and self._http is not None:
            self._http.close()
            self._http = None

    def __enter__(self) -> "LaunchClient":
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()

    # ---- client assertion ----

    def build_client_assertion(self) -> str:
        """Short-lived private_key_jwt proving this request comes from this app."""
        now = datetime.now(timezone.utc)
        payload = {
            "iss": self.client_id,
            "sub": self.client_id,
            "aud": self.audience,
            "iat": now,
            "exp": now + timedelta(seconds=ASSERTION_TTL_SECONDS),
            "jti": str(uuid.uuid4()),
        }
        try:
            return jwt.encode(payload, self._signing_key, algorithm="RS256")
        except Exception as exc:  # pragma: no cover - the key was checked when the client was built
            raise LaunchConfigError(f"Could not sign the client assertion: {exc.__class__.__name__}",
                                    code="config_private_key") from None

    # ---- source side ----

    def create_launch(self, target: str, email: str, context: Optional[Dict[str, Any]] = None) -> LaunchResult:
        """Ask for a one-time link that opens `target` signed in as `email`.
        Build `context` on your server; the target treats it as untrusted."""
        if not self.launch_endpoint:
            raise LaunchConfigError("The launch endpoint is not configured", code="config_endpoints")
        if not isinstance(target, str) or not _CLIENT_ID_RE.match(target):
            raise LaunchRejected("target is not a valid app id", code="invalid_target")
        if not isinstance(email, str) or "@" not in email:
            raise LaunchRejected("email is not a valid address", code="invalid_email")
        if context is not None and not isinstance(context, dict):
            raise LaunchRejected("context must be a dict", code="invalid_context")

        body = self._post(self.launch_endpoint, {
            "client_assertion": self.build_client_assertion(),
            "target": target,
            "email": email.strip(),
            "context": context,
        })
        launch_url, expires_in = body.get("launch_url"), body.get("expires_in")
        if not isinstance(launch_url, str) or not launch_url.startswith(("https://", "http://")):
            raise OrchestratorUnavailable("Orchestrator returned no launch URL", code="bad_response")
        logger.info("sso launch link created: %s -> %s for %s", self.client_id, target, email.strip().lower())
        return LaunchResult(launch_url=launch_url, expires_in=int(expires_in or 0))

    def launch_url(self, target: str, email: str, context: Optional[Dict[str, Any]] = None) -> str:
        return self.create_launch(target, email, context).launch_url

    async def acreate_launch(self, target: str, email: str, context: Optional[Dict[str, Any]] = None) -> LaunchResult:
        """create_launch for async code; the network call runs in a worker thread."""
        return await run_in_thread(self.create_launch, target, email, context)

    async def alaunch_url(self, target: str, email: str, context: Optional[Dict[str, Any]] = None) -> str:
        return (await self.acreate_launch(target, email, context)).launch_url

    # ---- target side ----

    def redeem(self, code: str) -> Identity:
        """Swap a launch code for the user's verified identity."""
        if not self.redeem_endpoint:
            raise LaunchConfigError("The redeem endpoint is not configured", code="config_endpoints")
        if not isinstance(code, str) or not _CODE_RE.match(code.strip()):
            raise InvalidLaunchCode("The sign-in link is not valid", code="invalid_or_expired_code", status=400)
        # Make sure we can verify the answer before the single-use code is spent.
        self._key_for(None)

        body = self._post(self.redeem_endpoint, {
            "client_assertion": self.build_client_assertion(),
            "code": code.strip(),
        })
        token = body.get("identity_token")
        if not isinstance(token, str) or not token:
            raise OrchestratorUnavailable("Orchestrator returned no identity token", code="bad_response")
        identity = self.verify_identity_token(token)
        if self.require_verified_email and identity.email_verified is not True:
            raise EmailNotVerified(f"{identity.email} has not confirmed their email with the SSO",
                                   code="email_not_verified", email=identity.email)
        return identity

    async def aredeem(self, code: str) -> Identity:
        """redeem for async code; the network call runs in a worker thread."""
        return await run_in_thread(self.redeem, code)

    def verify_identity_token(self, token: str) -> Identity:
        try:
            kid = jwt.get_unverified_header(token).get("kid")
        except jwt.PyJWTError as exc:
            raise LaunchRejected(f"Identity token is malformed: {exc}", code="invalid_identity_token") from exc
        try:
            claims = self._decode(token, self._key_for(kid))
        except jwt.InvalidSignatureError:
            # The orchestrator may have moved to a new key: fetch its keys once more.
            key = self._key_for(kid, refresh=True)
            if key is None:
                raise LaunchRejected("Identity token signature is invalid", code="invalid_identity_token") from None
            try:
                claims = self._decode(token, key)
            except jwt.PyJWTError as exc:
                raise LaunchRejected(f"Identity token failed verification: {exc}",
                                     code="invalid_identity_token") from exc
        except jwt.PyJWTError as exc:
            raise LaunchRejected(f"Identity token failed verification: {exc}", code="invalid_identity_token") from exc

        email = claims.get("email")
        if not isinstance(email, str) or "@" not in email or email != claims.get("sub"):
            raise LaunchRejected("Identity token has no valid email", code="invalid_identity_token")
        source = claims.get("src")
        context = claims.get("ctx") or {}
        if not isinstance(source, str) or not isinstance(context, dict):
            raise LaunchRejected("Identity token has invalid src/ctx", code="invalid_identity_token")
        return Identity(email=email.strip().lower(), source=source, context=context, claims=claims)

    def _decode(self, token: str, key: Any) -> Dict[str, Any]:
        return jwt.decode(
            token,
            key,
            algorithms=["RS256"],
            audience=self.client_id,
            issuer=self.orchestrator_issuer,
            leeway=CLOCK_LEEWAY_SECONDS,
            options={"require": ["exp", "iat", "iss", "aud", "sub", "email", "jti"]},
        )

    # ---- the orchestrator's public keys ----

    def _key_for(self, kid: Optional[str], *, refresh: bool = False):
        """The key to verify a token with `kid`. With refresh, fetch the keys
        again first (at most every KEY_REFRESH_MIN_SECONDS); returns None when
        that isn't possible, so the caller keeps its original error."""
        if self._pinned_key is not None:
            return None if refresh else self._pinned_key
        if not self.config_uri and not self.jwks_uri:
            raise LaunchConfigError(
                "The orchestrator public key is not configured: set SSO_ORCHESTRATOR_URL to fetch it, "
                "or SSO_ORCHESTRATOR_PUBLIC_KEY_PATH to pin it", code="config_public_key")
        with self._key_lock:
            age = time.monotonic() - self._keys_at
            unknown = kid is not None and self._keys is not None and kid not in self._keys
            if self._keys is None or ((refresh or unknown) and age >= KEY_REFRESH_MIN_SECONDS):
                self._keys = self._fetch_keys()
                self._keys_at = time.monotonic()
            elif refresh:
                return None
            keys = self._keys
        return keys.get(kid) or keys.get(None) or next(iter(keys.values()))

    def _fetch_keys(self) -> Dict[Optional[str], Any]:
        """{kid: key} published by the orchestrator; None is its default key."""
        keys: Dict[Optional[str], Any] = {}
        jwks_uri = self.jwks_uri
        if self.config_uri:
            config = self._get_json(self.config_uri)
            pem = config.get("orchestrator_public_key_pem") or ""
            if "PUBLIC KEY" in pem:
                keys[None] = _load_public_key(pem)
            jwks_uri = jwks_uri or config.get("jwks_uri")
        if jwks_uri:
            try:
                _check_url("the orchestrator's jwks_uri", jwks_uri, self.allow_http)
                for jwk in (self._get_json(jwks_uri).get("keys") or []):
                    if isinstance(jwk, dict) and jwk.get("kty") == "RSA" and jwk.get("kid"):
                        keys[str(jwk["kid"])] = jwt.PyJWK(jwk).key
            except (LaunchError, jwt.PyJWTError, ValueError, TypeError) as exc:
                if not keys:
                    raise
                logger.warning("sso_client: could not read the orchestrator's key set (%s); "
                               "using its published key", exc)
        if not keys:
            raise LaunchConfigError("The orchestrator did not publish a public key", code="config_public_key")
        logger.info("sso_client: loaded %d orchestrator key(s)", len(keys))
        return keys

    def signed_get(self, url: str) -> httpx.Response:
        """GET from the orchestrator as this app. Its config and public keys
        (/sso/config, /sso/jwks.json) answer registered apps only: the request
        carries a client assertion, the same proof as launch and redeem."""
        headers = {"Authorization": f"Bearer {self.build_client_assertion()}"}
        try:
            response = self._http_client().get(url, headers=headers, timeout=self.timeout)
        except httpx.HTTPError as exc:
            raise OrchestratorUnavailable(f"Could not reach the orchestrator at {url}: {exc}",
                                          code="unreachable") from exc
        if response.status_code in (401, 403, 404):
            # A server that answers registered apps only says 404 to anyone
            # else. Same error as a launch or redeem with an unknown key.
            raise LaunchRejected(
                f"The orchestrator didn't accept this app at {url} ({response.status_code}): check "
                "SSO_CLIENT_ID and this app's private key, or re-run `sso-client setup`",
                code="invalid_client", status=response.status_code)
        if response.status_code >= 400:
            raise OrchestratorUnavailable(f"Orchestrator error ({response.status_code}) from {url}",
                                          code="orchestrator_error", status=response.status_code)
        return response

    def _get_json(self, url: str) -> Dict[str, Any]:
        response = self.signed_get(url)
        try:
            body = response.json()
        except ValueError:
            body = None
        if not isinstance(body, dict):
            raise OrchestratorUnavailable(f"Unexpected answer from {url}", code="bad_response")
        return body

    # ---- HTTP ----

    def _post(self, url: str, payload: dict) -> dict:
        """POST JSON. A failed connection (request never sent) is retried once;
        anything else is not, because a launch code is single use."""
        attempts = 2
        http = self._http_client()
        for attempt in range(attempts):
            try:
                response = http.post(url, json=payload, timeout=self.timeout)
                break
            except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
                if attempt + 1 == attempts:
                    raise OrchestratorUnavailable(f"Could not reach the orchestrator: {exc}", code="unreachable") from exc
                # Each attempt needs a fresh assertion (jti is single use).
                payload = {**payload, "client_assertion": self.build_client_assertion()}
            except httpx.HTTPError as exc:
                raise OrchestratorUnavailable(f"Orchestrator request failed: {exc}", code="unreachable") from exc

        if response.status_code >= 500:
            raise OrchestratorUnavailable(
                f"Orchestrator error ({response.status_code})", code="orchestrator_error", status=response.status_code,
            )
        try:
            body = response.json()
        except ValueError:
            body = {}
        if response.status_code >= 400:
            code, message = _error_from(body, response.status_code)
            error_cls = InvalidLaunchCode if code == "invalid_or_expired_code" else LaunchRejected
            raise error_cls(message, code=code, status=response.status_code)
        if not isinstance(body, dict):
            raise OrchestratorUnavailable("Orchestrator returned an unexpected body", code="bad_response")
        return body


def _error_from(body: Any, status: int):
    """Orchestrator errors look like {"detail": {"code", "message"}}, a plain
    {"detail": "..."} or FastAPI's 422 list; normalise all three."""
    detail = body.get("detail") if isinstance(body, dict) else None
    if isinstance(detail, dict):
        return str(detail.get("code") or f"http_{status}"), str(detail.get("message") or "Request rejected")
    if isinstance(detail, str):
        return f"http_{status}", detail
    if isinstance(detail, list):
        return "invalid_request", "; ".join(str(d.get("msg", d)) for d in detail if isinstance(d, dict)) or "Invalid request"
    return f"http_{status}", "Request rejected"


# =============================================================================
# A client built when first needed
# =============================================================================

class LazyLaunchClient:
    """Builds the LaunchClient on first use, so an app starts even when SSO
    isn't set up on this server: SSO calls then fail with SSO_UNAVAILABLE (and
    a clear log line) while everything else keeps working. A failed build is
    tried again on the next call; a built client is kept.

    It has the same methods as LaunchClient. `problem` says what's wrong, or
    is None when the client works.
    """

    def __init__(self, factory: Callable[[], LaunchClient]):
        self._factory = factory
        self._client: Optional[LaunchClient] = None
        self._lock = threading.Lock()
        self.problem: Optional[str] = None

    def get(self) -> LaunchClient:
        """The LaunchClient, or LaunchConfigError when it can't be built."""
        if self._client is not None:
            return self._client
        with self._lock:
            if self._client is None:
                try:
                    self._client = self._factory()
                except LaunchConfigError as exc:
                    if self.problem != exc.message:
                        logger.error("sso_client: SSO is off on this server: %s", exc.message)
                    self.problem = exc.message
                    raise
                self.problem = None
        return self._client

    def check(self) -> Optional[str]:
        """Try to build the client now; returns the problem, or None."""
        try:
            self.get()
        except LaunchConfigError:
            pass
        return self.problem

    @property
    def client_id(self) -> Optional[str]:
        return self._client.client_id if self._client is not None else None

    def __getattr__(self, name: str):
        # create_launch, launch_url, redeem, verify_identity_token, the async
        # versions, close, ...: all from the built client.
        if name.startswith("_"):
            raise AttributeError(name)
        return getattr(self.get(), name)

"""A fake orchestrator for the SDK's tests.

It behaves like the real one where the SDK depends on it: it checks each
client assertion against the app's public key (signature, audience, single-use
jti), keeps launch codes single use, signs identity tokens with its own key
(kid in the header), and publishes that key in /sso/config and /sso/jwks.json,
to registered apps only (a signed request; 404 to anyone else).
No network: httpx.MockTransport answers in-process.
"""
from __future__ import annotations

import json
import secrets
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any, Dict, Optional

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

BASE = "https://sso.test/auth_orchestrator"
APP_ID = "my_app"


def make_keypair(bits: int = 2048) -> SimpleNamespace:
    private = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    return SimpleNamespace(
        key=private,
        private_pem=private.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
        ).decode(),
        public_pem=private.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode(),
    )


@pytest.fixture(scope="session")
def app_keys() -> SimpleNamespace:
    return make_keypair()


@pytest.fixture(scope="session")
def other_keys() -> SimpleNamespace:
    return make_keypair()


@pytest.fixture(scope="session")
def orchestrator_keys() -> SimpleNamespace:
    return make_keypair()


def _error(status: int, code: str, message: str = "refused") -> httpx.Response:
    return httpx.Response(status, json={"detail": {"code": code, "message": message}})


class FakeOrchestrator:
    def __init__(self, app_public_pem: str, signing_keys: SimpleNamespace, kid: str = "orchestrator"):
        self.app_public_pem = app_public_pem
        self.signing = signing_keys
        self.kid = kid
        self.codes: Dict[str, Dict[str, Any]] = {}
        self.used_jtis = set()
        self.launches = []          # bodies of accepted /sso/launch calls
        self.requests = []          # (method, path) of every call
        self.launch_error: Optional[httpx.Response] = None
        self.redeem_error: Optional[httpx.Response] = None
        self.date_header: Optional[str] = None
        self.down = False
        # False: like an SSO server with DISCOVERY_ACCESS=signed (the default),
        # /sso/config and /sso/jwks.json answer registered apps only (404 to
        # anyone else). True: like an older server that shows them to anyone.
        self.public_discovery = False

    # ---- test helpers ----

    def issue_code(self, email: str = "Priya@Example.com", *, source: str = "sso_portal",
                   context: Optional[dict] = None, email_verified: Optional[bool] = True,
                   **claims: Any) -> str:
        code = secrets.token_urlsafe(32)
        self.codes[code] = dict(email=email.strip().lower(), source=source, context=context or {},
                                email_verified=email_verified, claims=claims, used=False)
        return code

    def rotate(self, keys: SimpleNamespace, kid: str) -> None:
        self.signing, self.kid = keys, kid

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self.handle))

    def token(self, email: str, *, audience: str = APP_ID, keys: Optional[SimpleNamespace] = None,
              kid: Optional[str] = None, **claims: Any) -> str:
        now = datetime.now(timezone.utc)
        payload = {"iss": "orchestrator", "aud": audience, "sub": email, "email": email, "src": "sso_portal",
                   "ctx": {}, "iat": now, "nbf": now, "exp": now + timedelta(seconds=120),
                   "jti": secrets.token_hex(8)}
        payload.update(claims)
        return jwt.encode(payload, (keys or self.signing).key, algorithm="RS256",
                          headers={"kid": kid or self.kid})

    # ---- the orchestrator ----

    def config(self) -> Dict[str, Any]:
        return {
            "audience": "orchestrator",
            "config_uri": f"{BASE}/sso/config", "jwks_uri": f"{BASE}/sso/jwks.json",
            "launch_endpoint": f"{BASE}/sso/launch", "redeem_endpoint": f"{BASE}/sso/redeem",
            "setup_endpoint": f"{BASE}/sso/setup",
            "identity_token_issuer": "orchestrator",
            "orchestrator_public_key_pem": self.signing.public_pem,
        }

    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.replace("/auth_orchestrator", "", 1)
        self.requests.append((request.method, path))
        if self.down:
            raise httpx.ConnectError("connection refused", request=request)
        headers = {"date": self.date_header} if self.date_header else {}
        if request.method == "GET" and path in ("/sso/config", "/sso/jwks.json") and not self.public_discovery:
            scheme, _, assertion = request.headers.get("authorization", "").partition(" ")
            if scheme.lower() != "bearer" or self._authenticate(assertion) is None:
                return httpx.Response(404, json={"detail": "Not Found"})
        if request.method == "GET" and path == "/sso/config":
            return httpx.Response(200, headers=headers, json=self.config())
        if request.method == "GET" and path == "/sso/jwks.json":
            jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.signing.key.public_key()))
            jwk.update({"kid": self.kid, "use": "sig", "alg": "RS256"})
            return httpx.Response(200, json={"keys": [jwk]})
        if request.method == "POST" and path in ("/sso/redeem", "/sso/launch"):
            body = json.loads(request.content or b"{}")
            client_id = self._authenticate(body.get("client_assertion"))
            if client_id is None:
                return _error(401, "invalid_client", "Client assertion signature or claims are invalid")
            return self._redeem(body) if path == "/sso/redeem" else self._launch(body, client_id)
        return httpx.Response(404, json={"detail": "Not Found"})

    def _authenticate(self, assertion: Any) -> Optional[str]:
        try:
            claims = jwt.decode(assertion, self.app_public_pem, algorithms=["RS256"], audience="orchestrator",
                                options={"require": ["exp", "iat", "iss", "sub", "jti"]})
        except jwt.PyJWTError:
            return None
        if claims["jti"] in self.used_jtis or claims["iss"] != claims["sub"]:
            return None
        self.used_jtis.add(claims["jti"])
        return claims["iss"]

    def _redeem(self, body: dict) -> httpx.Response:
        if self.redeem_error is not None:
            return self.redeem_error
        record = self.codes.get(body.get("code"))
        if record is None or record["used"]:
            return _error(400, "invalid_or_expired_code", "This sign-in link has expired or was already used")
        record["used"] = True
        claims = dict(record["claims"])
        if record["email_verified"] is not None:
            claims["email_verified"] = record["email_verified"]
        token = self.token(record["email"], src=record["source"], ctx=record["context"], **claims)
        return httpx.Response(200, json={"identity_token": token, "email": record["email"],
                                         "source": record["source"], "context": record["context"],
                                         "expires_in": 120})

    def _launch(self, body: dict, client_id: str) -> httpx.Response:
        if self.launch_error is not None:
            return self.launch_error
        self.launches.append({**body, "client_id": client_id})
        return httpx.Response(200, json={"launch_url": "https://target.test/sso#code=" + secrets.token_urlsafe(32),
                                         "expires_in": 60})


@pytest.fixture
def orchestrator(app_keys, orchestrator_keys) -> FakeOrchestrator:
    return FakeOrchestrator(app_keys.public_pem, orchestrator_keys)


@pytest.fixture
def settings(app_keys) -> Dict[str, str]:
    """The three settings an app needs."""
    return {"SSO_CLIENT_ID": APP_ID, "SSO_CLIENT_PRIVATE_KEY": app_keys.private_pem, "SSO_ORCHESTRATOR_URL": BASE}


@pytest.fixture
def client(settings, orchestrator):
    from sso_client import LaunchClient

    with LaunchClient.from_config(settings, http_client=orchestrator.client()) as built:
        yield built


@pytest.fixture(autouse=True)
def _clean_sso_env(monkeypatch):
    """Tests never see the developer's own SSO_* variables, and leave none
    behind (load_env_file sets them directly)."""
    import os

    for name in list(os.environ):
        if name.startswith("SSO_"):
            monkeypatch.delenv(name)
    yield
    for name in [n for n in os.environ if n.startswith("SSO_")]:
        del os.environ[name]

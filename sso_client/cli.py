"""`sso-client` command line tool.

`sso-client setup` onboards an app for cookie-free app launch in one command
(safe to re-run; it reuses what already exists):

  1. creates an RSA key pair LOCALLY, or reuses the existing one
  2. registers only the PUBLIC key (the private key never leaves the machine)
     and the app's landing URL, with either
       --code     a one-time setup code a super admin made on the SSO portal
                  (recommended: no admin password on developers' machines), or
       --client-id + an admin login, which also registers the project and
                  sets which apps may open this one
  3. writes the SSO block of .env

The private key goes in a file in keys/ by default. With --key-in-env it goes in
.env as SSO_CLIENT_PRIVATE_KEY instead, and no keys folder is made.

`sso-client check` then tests the setup end to end without signing anyone in:
the settings, the connection to the orchestrator, its public key, the server
clock, and whether the orchestrator accepts this app's key.
"""
from __future__ import annotations

import argparse
import getpass
import os
import pathlib
import secrets
import sys
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from .launch import (
    CLOCK_LEEWAY_SECONDS,
    _CLIENT_ID_RE,
    InvalidLaunchCode,
    LaunchClient,
    LaunchConfigError,
    LaunchError,
    _check_url,
    _env_file_values,
    load_env_file,
)

RSA_KEY_SIZE = 2048
PRIVATE_KEY_VAR = "SSO_CLIENT_PRIVATE_KEY"


def _generate_keypair() -> tuple[str, str]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_SIZE)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    return private_pem, public_pem


# The marker text predates `setup`; it stays as is so blocks already written
# into apps' .env files keep being found and replaced.
BEGIN_MARK = "# >>> sso-client init >>>"
END_MARK = "# <<< sso-client init <<<"


def _write_env_block(env_path: pathlib.Path, block: str) -> str:
    """Add/refresh the SSO block WITHOUT destroying an existing .env.

    The block is delimited by markers, so re-running setup replaces only our
    section and leaves every other variable in the file untouched.
    """
    new_block = f"{BEGIN_MARK}\n{block.strip()}\n{END_MARK}\n"

    if not env_path.exists():
        env_path.parent.mkdir(parents=True, exist_ok=True)
        env_path.write_text(new_block, encoding="utf-8")
        return "created"

    existing = env_path.read_text(encoding="utf-8")
    if BEGIN_MARK in existing and END_MARK in existing:
        head, rest = existing.split(BEGIN_MARK, 1)
        _, tail = rest.split(END_MARK, 1)
        head = head.rstrip("\n")
        updated = (head + "\n\n" if head else "") + new_block + tail.lstrip("\n")
        env_path.write_text(updated, encoding="utf-8")
        return "updated existing SSO block in"

    updated = existing.rstrip("\n") + "\n\n" + new_block
    env_path.write_text(updated, encoding="utf-8")
    return "appended SSO block to"


def _fail(message: str) -> None:
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(2)


# =============================================================================
# setup (app launch)
# =============================================================================

def _detail(resp: httpx.Response) -> str:
    """The orchestrator's error message, from {"detail": "..."} or {"detail": {"message": ...}}."""
    try:
        body = resp.json()
    except ValueError:
        return resp.text[:200]
    detail = body.get("detail") if isinstance(body, dict) else body
    if isinstance(detail, dict):
        return str(detail.get("message") or detail.get("code") or detail)
    return str(detail)


def _admin_token(http: httpx.Client, base: str, args: argparse.Namespace) -> str:
    if args.admin_token:
        return args.admin_token
    user = args.admin_user or os.getenv("SSO_ADMIN_USER") or input("SSO admin email: ").strip()
    password = os.getenv("SSO_ADMIN_PASSWORD") or getpass.getpass("SSO admin password: ")
    resp = http.post(f"{base}/login", json={"username": user, "password": password})
    if resp.status_code != 200:
        _fail(f"admin login failed ({resp.status_code}): {_detail(resp)}")
    return resp.json()["access_token"]


def _owner_only(path: pathlib.Path) -> None:
    try:
        os.chmod(path, 0o600)  # best effort; no-op on some platforms
    except OSError:
        pass


def _public_pem_of(private_pem: str) -> str:
    key = serialization.load_pem_private_key(private_pem.encode("utf-8"), password=None)
    return key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")


def _inline_key_in(env_file: pathlib.Path, client_id: str) -> str:
    """The key an earlier `setup --key-in-env` left in .env for this app, or ""."""
    if not env_file.is_file():
        return ""
    values = _env_file_values(env_file)
    if values.get("SSO_CLIENT_ID", client_id) != client_id:
        return ""
    return values.get(PRIVATE_KEY_VAR, "").replace("\\n", "\n")


def _load_or_create_keypair(
    keys_dir: pathlib.Path, env_file: pathlib.Path, client_id: str, rotate: bool, key_in_env: bool,
) -> tuple[str, str, bool]:
    """Reuse the app's private key if there is one, so re-running setup changes
    nothing. Both places are checked, the chosen one first, so switching between
    them keeps the key. Otherwise (or with rotate) make a new pair. Returns
    (private key PEM, public key PEM, created)."""
    if not rotate:
        private_path = keys_dir / f"{client_id}_private.pem"
        in_file = private_path.read_text(encoding="utf-8") if private_path.exists() else ""
        in_env = _inline_key_in(env_file, client_id)
        existing = (in_env or in_file) if key_in_env else (in_file or in_env)
        if existing:
            return existing, _public_pem_of(existing), False
    private_pem, public_pem = _generate_keypair()
    return private_pem, public_pem, True


def _save_key_files(keys_dir: pathlib.Path, client_id: str, private_pem: str, public_pem: str) -> None:
    keys_dir.mkdir(parents=True, exist_ok=True)
    private_path = keys_dir / f"{client_id}_private.pem"
    private_path.write_text(private_pem, encoding="utf-8")
    _owner_only(private_path)
    (keys_dir / f"{client_id}_public.pem").write_text(public_pem, encoding="utf-8")


def _pem_on_one_line(pem: str) -> str:
    return pem.strip().replace("\r\n", "\n").replace("\n", "\\n")


def _path_for_env(path: pathlib.Path, env_file: pathlib.Path) -> str:
    """`path` relative to the .env's folder, which is how load_env_file() reads it."""
    try:
        rel = pathlib.Path(os.path.relpath(path.resolve(), env_file.resolve().parent)).as_posix()
    except ValueError:  # another drive on Windows
        return path.resolve().as_posix()
    return rel if rel.startswith(".") else f"./{rel}"


def _render_launch_env(client_id: str, base: str, cfg: dict, key_setting: str, orch_pub_path: str,
                       allow_http: bool = False) -> str:
    """The SSO block: the app's id, its key, and the orchestrator's URL; every
    endpoint is derived from the URL. The orchestrator's public key is fetched
    from it over https (so a new orchestrator key needs no change here),
    unless --pin-orchestrator-key wrote a copy."""
    lines = [
        "# --- SSO (written by `sso-client setup`; re-run it to refresh, `sso-client check` to test) ---",
        f"SSO_CLIENT_ID={client_id}",
        key_setting,
        f"SSO_ORCHESTRATOR_URL={base}",
    ]
    # Only when the orchestrator doesn't use the defaults.
    if cfg.get("audience", "orchestrator") != "orchestrator":
        lines.append(f"SSO_AUDIENCE={cfg['audience']}")
    if cfg.get("identity_token_issuer", "orchestrator") != "orchestrator":
        lines.append(f"SSO_ORCHESTRATOR_ISSUER={cfg['identity_token_issuer']}")
    if orch_pub_path:
        lines.append(f"SSO_ORCHESTRATOR_PUBLIC_KEY_PATH={orch_pub_path}")
    if allow_http:
        lines.append("# http to the orchestrator: private network only, never over the internet")
        lines.append("SSO_ALLOW_HTTP=true")
    return "\n".join(lines) + "\n"


def _setup_code_parts(code: str) -> str:
    """The app id at the start of a setup code (`<client_id>:<secret>`)."""
    client_id, separator, secret = code.partition(":")
    if not separator or not _CLIENT_ID_RE.match(client_id) or len(secret) < 30:
        _fail("--code doesn't look like a setup code (<app id>:<secret>); copy it again from the SSO portal")
    return client_id


def _register_with_admin(http: httpx.Client, base: str, args: argparse.Namespace, client_id: str,
                         app_url: str, landing_url: str, public_pem: str) -> dict:
    """The admin way: log in, register the project and the key, set the launch settings."""
    auth = {"Authorization": f"Bearer {_admin_token(http, base, args)}"}
    resp = http.post(f"{base}/create_project", headers=auth, json={
        "client_id": client_id,
        "project_name": args.name or client_id,
        "launch_url": app_url,
    })
    if resp.status_code == 200:
        print("  project registered")
    elif resp.status_code == 400 and "already exists" in _detail(resp):
        print("  project already registered")
    else:
        _fail(f"could not register the project ({resp.status_code}): {_detail(resp)}")

    resp = http.post(f"{base}/projects/{client_id}/keys", headers=auth, json={"public_key_pem": public_pem})
    if resp.status_code != 200:
        _fail(f"could not register the public key ({resp.status_code}): {_detail(resp)}")
    fingerprint = resp.json().get("fingerprint")

    if args.allowed_sources is None:
        current = http.get(f"{base}/projects/{client_id}/launch-settings", headers=auth)
        sources = current.json().get("allowed_sources", []) if current.status_code == 200 else []
    else:
        sources = [s.strip() for s in args.allowed_sources.split(",") if s.strip()]
    resp = http.put(f"{base}/projects/{client_id}/launch-settings", headers=auth,
                    json={"landing_url": landing_url, "allowed_sources": sources})
    if resp.status_code != 200:
        _fail(f"could not save the launch settings ({resp.status_code}): {_detail(resp)}")
    saved = resp.json()
    return {"fingerprint": fingerprint, "landing_url": saved["landing_url"],
            "allowed_sources": saved["allowed_sources"]}


def _register_with_code(http: httpx.Client, base: str, args: argparse.Namespace, code: str,
                        landing_url: str, public_pem: str) -> dict:
    """The setup-code way: one call, no admin password. Which apps may open
    this one stays with the SSO admins. The answer carries the SSO's config
    (the setup code is the proof: the app has no key registered yet)."""
    resp = http.post(f"{base}/sso/setup",
                     json={"setup_code": code, "public_key_pem": public_pem, "landing_url": landing_url})
    if resp.status_code in (404, 405):
        _fail("this SSO server doesn't take setup codes yet: ask your SSO admin to update it, "
              "or use --client-id with --admin-user")
    if resp.status_code != 200:
        _fail(f"the setup code was refused ({resp.status_code}): {_detail(resp)}")
    saved = resp.json()
    print(f"  setup code accepted for {saved.get('project_name') or saved.get('client_id')}")
    if args.allowed_sources is not None:
        print("  note: --allowed-sources is ignored with --code; your SSO admin sets which apps may open this one")
    return saved


def _config_as_app(http: httpx.Client, base: str, client_id: str, private_pem: str, allow_http: bool) -> dict:
    """The SSO's config, read as this app (signed with its just-registered key)."""
    try:
        client = LaunchClient.from_settings(client_id=client_id, private_key=private_pem, orchestrator_url=base,
                                            http_client=http, allow_http=allow_http)
        return client._get_json(client.config_uri)
    except LaunchError as exc:
        _fail(f"the key is registered, but the SSO's config couldn't be read: {exc.message}")


def cmd_setup(args: argparse.Namespace, http: httpx.Client | None = None) -> None:
    if http is None:
        with httpx.Client(timeout=10.0) as own_http:
            return cmd_setup(args, own_http)

    base = (args.orchestrator or os.getenv("SSO_ORCHESTRATOR_URL") or "").rstrip("/")
    if not base:
        _fail("provide --orchestrator (or set SSO_ORCHESTRATOR_URL), e.g. https://sso.example.com/auth_orchestrator")
    # The setup code (or admin password) and the app's public key travel to this URL.
    try:
        _check_url("--orchestrator", base, args.allow_http)
    except LaunchConfigError as exc:
        _fail(f"{exc.message}; add --allow-http only for a private network")

    code = (args.code or os.getenv("SSO_SETUP_CODE") or "").strip()
    client_id = args.client_id
    if code:
        code_client = _setup_code_parts(code)
        if client_id and client_id != code_client:
            _fail(f"--client-id {client_id} doesn't match the setup code, which is for {code_client}")
        client_id = code_client
    elif not client_id:
        _fail("give --code (a setup code from the SSO portal: open the app there, then Integration setup), "
              "or --client-id with an SSO admin login")
    if not _CLIENT_ID_RE.match(client_id):
        _fail("--client-id may use letters, digits, '_', '.' and '-' only")
    app_url = args.app_url.rstrip("/")
    landing_url = f"{app_url}/{args.landing_path.lstrip('/')}"
    env_file = pathlib.Path(args.env_file)
    keys_dir = pathlib.Path(args.keys_dir)
    print(f"Setting up {client_id} on {base}")

    # 1. key pair; only the public half is sent
    private_pem, public_pem, created = _load_or_create_keypair(
        keys_dir, env_file, client_id, args.rotate_key, args.key_in_env,
    )
    private_path = keys_dir / f"{client_id}_private.pem"
    if args.key_in_env:
        key_setting = f'{PRIVATE_KEY_VAR}="{_pem_on_one_line(private_pem)}"'
        key_place = f"{env_file}: {PRIVATE_KEY_VAR}"
        # Saved now, not in step 4, so a failure below can't lose the key
        # that is about to be registered.
        _write_env_block(env_file, _render_launch_env(client_id, base, {}, key_setting, "", args.allow_http))
        _owner_only(env_file)
    else:
        if created or not private_path.exists():
            _save_key_files(keys_dir, client_id, private_pem, public_pem)
        key_setting = f"SSO_CLIENT_PRIVATE_KEY_PATH={_path_for_env(private_path, env_file)}"
        key_place = str(private_path)

    # 2. register: the public key, where launch links open (and, as an admin,
    #    which apps may send users here)
    if code:
        saved = _register_with_code(http, base, args, code, landing_url, public_pem)
    else:
        saved = _register_with_admin(http, base, args, client_id, app_url, landing_url, public_pem)
    print(f"  {'generated' if created else 'reused'} {key_place}  (secret: keep it out of git)")
    print(f"  public key registered, fingerprint {saved.get('fingerprint')}")
    if args.key_in_env and private_path.exists():
        print(f"  note: {private_path} is not used any more; you can delete it")
    print(f"  landing URL {saved.get('landing_url')}")
    print(f"  can be opened from: {', '.join(['the SSO portal'] + list(saved.get('allowed_sources') or []))}")

    # 3. the SSO's config (audience, issuer, its public key): in the setup
    #    answer, or read as this app now that its key is registered (the SSO
    #    shows its config to registered apps only).
    cfg = saved.get("config") or _config_as_app(http, base, client_id, private_pem, args.allow_http)

    # 4. .env
    # By default the SDK fetches the orchestrator's public key from
    # SSO_ORCHESTRATOR_URL (https) when it needs it, and again when the
    # orchestrator changes keys. --pin-orchestrator-key keeps a copy instead.
    orch_pub_path = ""
    if args.pin_orchestrator_key and cfg.get("orchestrator_public_key_pem"):
        orch_path = keys_dir / "orchestrator_public.pem"
        keys_dir.mkdir(parents=True, exist_ok=True)
        orch_path.write_text(cfg["orchestrator_public_key_pem"], encoding="utf-8")
        orch_pub_path = _path_for_env(orch_path, env_file)
    env_action = _write_env_block(env_file, _render_launch_env(client_id, base, cfg, key_setting, orch_pub_path, args.allow_http))
    print(f"  {env_action} {env_file}")

    print("\nDone. Next:")
    print("  backend:  add_sso(app, on_login=...)  (FastAPI; other apps: handle_redeem, see the README)")
    print(f"  frontend: a page at {landing_url} that POSTs the #code to your /sso/login")
    print("  then:     sso-client check")


# =============================================================================
# check
# =============================================================================

def _report(ok: bool, text: str, hint: str = "") -> bool:
    print(f"  {'ok  ' if ok else 'FAIL'}  {text}")
    if hint and not ok:
        print(f"        -> {hint}")
    return ok


def cmd_check(args: argparse.Namespace, http: httpx.Client | None = None) -> None:
    """Test the setup without signing anyone in. Exits 1 on the first problem
    that stops SSO from working."""
    if args.env_file:
        load_env_file(args.env_file)
    print("Checking SSO for this app")

    # 1. settings and this app's key
    try:
        client = LaunchClient.from_config(None, http_client=http)
    except LaunchConfigError as exc:
        _report(False, f"settings: {exc.message}",
                "run `sso-client setup`, or set the SSO_* variables (see the README)")
        raise SystemExit(1)
    _report(True, f"settings: app {client.client_id}, private key loaded")
    if client.require_verified_email:
        _report(True, "people must have confirmed their email with the SSO (SSO_REQUIRE_VERIFIED_EMAIL)")

    with client:
        # 2. the orchestrator answers, over https, and the clocks agree
        config_uri = client.config_uri or ""
        if config_uri:
            # Read as this app: the SSO shows its config to registered apps only.
            try:
                response = client.signed_get(config_uri)
                config = response.json()
            except LaunchError as exc:
                if exc.code == "invalid_client":
                    _report(False, f"app key: the orchestrator doesn't accept this app ({exc.code})",
                            "check SSO_CLIENT_ID and the private key, or re-run `sso-client setup` for this app")
                else:
                    _report(False, f"orchestrator: can't read {config_uri}: {exc.message}",
                            "check SSO_ORCHESTRATOR_URL, and that this server can reach it")
                raise SystemExit(1)
            except ValueError as exc:
                _report(False, f"orchestrator: can't read {config_uri}: {exc}",
                        "check SSO_ORCHESTRATOR_URL, and that this server can reach it")
                raise SystemExit(1)
            _report(True, f"orchestrator: reachable at {config_uri}")
            skew = _clock_skew(response.headers.get("date"))
            if skew is not None and not _report(
                abs(skew) <= CLOCK_LEEWAY_SECONDS, f"clock: this server is {skew:+.0f}s from the orchestrator",
                f"sync this server's clock (NTP); more than {CLOCK_LEEWAY_SECONDS}s makes sign-ins fail",
            ):
                raise SystemExit(1)
        else:
            config = {}

        # 3. the orchestrator's public key (to verify who users are)
        try:
            client._key_for(None)
        except LaunchError as exc:
            _report(False, f"orchestrator key: {exc.message}",
                    "check SSO_ORCHESTRATOR_URL (or SSO_ORCHESTRATOR_PUBLIC_KEY_PATH)")
            raise SystemExit(1)
        if client._pinned_key is not None:
            pinned_ok = _same_key(client._pinned_key, config.get("orchestrator_public_key_pem"))
            if not _report(pinned_ok is not False, "orchestrator key: pinned copy"
                           + (" matches the orchestrator's" if pinned_ok else ""),
                           "the orchestrator has a new key: remove SSO_ORCHESTRATOR_PUBLIC_KEY_PATH "
                           "(the SDK then fetches it) or re-run setup with --pin-orchestrator-key"):
                raise SystemExit(1)
        else:
            _report(True, "orchestrator key: fetched over https, refreshed when it changes")

        # 4. the orchestrator accepts this app's key: a made-up code must be
        #    refused as a code, not because of who is asking.
        if client.redeem_endpoint:
            probe = "sso-client-check-" + secrets.token_urlsafe(18)
            try:
                client._post(client.redeem_endpoint, {"client_assertion": client.build_client_assertion(),
                                                      "code": probe})
                _report(False, "app key: the orchestrator accepted a made-up code", "report this to the SSO team")
                raise SystemExit(1)
            except InvalidLaunchCode:
                _report(True, "app key: registered, and accepted by the orchestrator")
            except LaunchError as exc:
                hint = ("the orchestrator doesn't know this key: re-run `sso-client setup` for this app"
                        if exc.code == "invalid_client" else "see the message; `sso-client setup` fixes most of these")
                _report(False, f"app key: {exc.message} ({exc.code})", hint)
                raise SystemExit(1)

    print("\nAll good. Open the app from the SSO portal to finish: you should land signed in.")


def _clock_skew(date_header: str | None) -> float | None:
    """Seconds this machine is ahead (+) or behind (-) the orchestrator."""
    if not date_header:
        return None
    try:
        theirs = parsedate_to_datetime(date_header)
    except (TypeError, ValueError):
        return None
    if theirs.tzinfo is None:
        theirs = theirs.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - theirs).total_seconds()


def _same_key(pinned, published_pem: str | None) -> bool | None:
    """Whether the pinned key is the one the orchestrator publishes; None if it
    publishes none."""
    if not published_pem:
        return None
    try:
        published = serialization.load_pem_public_key(published_pem.encode("utf-8"))
    except ValueError:
        return None
    return published.public_numbers() == pinned.public_numbers()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sso-client")
    sub = parser.add_subparsers(dest="command", required=True)

    setup = sub.add_parser("setup", help="onboard this app for app launch: project, keys, landing URL, .env (safe to re-run)")
    setup.add_argument("--code", help="a one-time setup code from the SSO portal (or env SSO_SETUP_CODE); "
                                      "no admin password needed")
    setup.add_argument("--client-id", help="the app's id (taken from --code when you use one)")
    setup.add_argument("--app-url", required=True, help="your frontend's base URL, e.g. http://localhost:5600")
    setup.add_argument("--orchestrator", help="orchestrator base URL (or env SSO_ORCHESTRATOR_URL), "
                                              "e.g. http://localhost:8010/auth_orchestrator")
    setup.add_argument("--landing-path", default="/sso",
                       help="landing page on your frontend (default /sso; hash-routed apps: '#/sso')")
    setup.add_argument("--name", help="name shown in the portal (default: the client id)")
    setup.add_argument("--allowed-sources", help="apps allowed to open this one, comma-separated "
                                                 "(default: keep the current list; the SSO portal is always allowed)")
    setup.add_argument("--admin-user", help="without --code: SSO admin email (or env SSO_ADMIN_USER; asked if missing)")
    setup.add_argument("--admin-token", help="without --code: an admin JWT, instead of logging in")
    setup.add_argument("--keys-dir", default="./keys")
    setup.add_argument("--key-in-env", action="store_true",
                       help=f"keep the private key in the .env file as {PRIVATE_KEY_VAR}, instead of a file in --keys-dir")
    setup.add_argument("--env-file", default=".env")
    setup.add_argument("--rotate-key", action="store_true", help="make a new key pair instead of reusing the existing one")
    setup.add_argument("--allow-http", action="store_true",
                       help="allow http to a non-local orchestrator (private networks only; writes SSO_ALLOW_HTTP=true)")
    setup.add_argument("--pin-orchestrator-key", action="store_true",
                       help="save the orchestrator's public key and trust only that copy (default: fetch it "
                            "over https, so a new orchestrator key needs no change here)")
    setup.set_defaults(func=cmd_setup)

    check = sub.add_parser("check", help="test this app's SSO setup end to end, without signing anyone in")
    check.add_argument("--env-file", default=".env",
                       help="read the SSO_* lines of this file first (default .env; '' to use only the environment)")
    check.set_defaults(func=cmd_check)
    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    try:
        args.func(args)
    except httpx.HTTPError as exc:
        _fail(f"request to the orchestrator failed: {exc}")


if __name__ == "__main__":
    main()

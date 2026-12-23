# sso-client

Sign people into your app from the SSO, and open other apps with them already
signed in. No cookies are shared between apps: every trust decision is made
server to server, and people are identified by **email**.

```
0. source page  --POST {your prefix}/sso/open {target, context}-->  source BE   (openApp(); the route add_sso adds with current_user_email=)
1. source BE  --POST /sso/launch {assertion, target, email, context}-->  SSO  -->  launch_url
2. browser opens launch_url = the target's landing page, with a one-time code in the #fragment (60 s, single use)
3. landing page  --POST {your prefix}/sso/login {code}-->  target BE   (the route add_sso adds to your app)
4. target BE  --POST /sso/redeem {assertion, code}-->  SSO  -->  signed identity token (sub = email)
5. target BE  verifies the token, finds the user by email, and signs them in with its own normal session
```

The SSO portal is a source too: people open your app from it through the same
steps 2 to 4.

**What the SDK does for you:** signs every request with your app's private key,
verifies the SSO's answer (signature, audience, expiry, issuer), follows SSO key
changes, refuses plain http to other machines, turns every failure into a
stable reason with a message that is safe to show, and logs each failure
without codes or keys. **What you write:** how to sign a user in by email, and
(to open other apps) who the current user is.

---

## Add SSO to an app

### 1. Install

The SDK comes as one file, `sso_client-0.7.1-py3-none-any.whl`: download it
from the app's **Integration setup** in the SSO portal (step 1), or get it from
the SSO team (the SDK's repo is private). Put it in your app's repo, in a
`vendor/` folder, and add this line to `requirements.txt`:

```text
./vendor/sso_client-0.7.1-py3-none-any.whl
```

Then `pip install -r requirements.txt`, run from the folder that holds
`requirements.txt`. Your servers and CI need no access to the SDK's repo.

Python 3.8 or newer. The file name carries the version, so a new SDK release
never changes a running app until you swap the file. **Not Python?** PHP has a
one-file drop-in, and any frontend can use the landing-page helper: see
[Other languages](#other-languages).

### 2. Register the app (one command)

Get a **setup code** from an SSO super admin: they open the app's Setup panel in
the SSO portal and click **Get setup code**. A code works once, for 24 hours,
and only for that app; no admin password is shared. Then, in your backend folder:

```bash
sso-client setup --code <setup code> \
  --app-url https://my-app.example.com \
  --orchestrator https://<sso host>/auth_orchestrator
```

It makes a key pair **on this machine** and registers only the public key,
sets the landing page (`<app-url>/sso`) and writes the SSO block of `.env`.
Re-running (with a new code) is safe: it reuses the key.

That writes three settings, all your app needs:

```bash
SSO_CLIENT_ID=my_app
SSO_CLIENT_PRIVATE_KEY_PATH=./keys/my_app_private.pem
SSO_ORCHESTRATOR_URL=https://<sso host>/auth_orchestrator
```

The private key is a secret: keep `keys/` and `.env` out of git.

| Option | |
|---|---|
| `--landing-path '#/sso'` | for hash-routed frontends (default `/sso`) |
| `--key-in-env` | keep the key in `.env` as `SSO_CLIENT_PRIVATE_KEY`, for hosts that take settings as variables |
| `--rotate-key` | make and register a new key pair. The old key keeps working for 24 hours, so running servers aren't cut off, unless an admin revokes it in the Setup panel |
| `--client-id my_app --admin-user <email>` | for SSO admins, instead of `--code`: signs in as you (password asked), creates the app if it is new, and takes `--name` and `--allowed-sources persona_ai,insignai` |
| `--allow-http` | http to an SSO on a private network (see [Security](#security)) |
| `--pin-orchestrator-key` | trust only a saved copy of the SSO's public key, instead of fetching it |

Then test the setup, without signing anyone in:

```bash
sso-client check
```

```
  ok    settings: app my_app, private key loaded
  ok    orchestrator: reachable at https://<sso host>/auth_orchestrator/sso/config
  ok    clock: this server is +0s from the orchestrator
  ok    orchestrator key: fetched over https, refreshed when it changes
  ok    app key: registered, and accepted by the orchestrator
```

Each failed line says what to do. It exits with 1 on a problem, so it can run
in a deploy pipeline. Run it on each server you deploy to.

### 3. Backend

You write **one function**: find the person by email and return what your
password login returns.

**FastAPI:**

```python
from sso_client import add_sso, NoAccount

async def login_by_email(identity):               # async or plain; add `request` as 2nd arg if you need it
    user = await users.find_active(identity.email)
    if user is None:
        raise NoAccount()                         # -> 404 {"reason": "NO_ACCOUNT", ...}
    return await make_session(user)               # same response as your /login

sso = add_sso(app, on_login=login_by_email, prefix="/api")
# POST /api/sso/login  {"code": "..."}  ->  your on_login's response
```

**Flask, Django or any other Python app:** build the client once, then call
`handle_redeem` from your route.

```python
from sso_client import LaunchClient, NoAccount, handle_redeem, load_env_file

load_env_file()                     # SSO_* lines of ./.env (or skip it, see Settings)
sso = LaunchClient.from_config()    # once, at startup; it is thread-safe

def login_by_email(identity):
    user = User.query.filter_by(email=identity.email, active=True).first()
    if user is None:
        raise NoAccount()
    return make_session(user)

@app.post("/api/sso/login")                      # Flask
def sso_redeem():
    return handle_redeem(sso, request.get_json(silent=True), on_login=login_by_email)
```

Without `on_error`, a failure returns `(body, status)`, which Flask sends as
is. For Django or your own format, pass `on_error` (see [Errors](#errors-your-frontend-sees)).

### 4. Frontend: the landing page

A public page at your landing URL (`/sso`) that posts the code and stores the
session exactly as after a password login. The quickest way is
[`connectors/js/sso-landing.js`](connectors/js/sso-landing.js): copy it into
your frontend (an ES module, no dependencies, types in `sso-landing.d.ts`).

```js
import { handleLanding } from "./sso-landing.js";

handleLanding({
  endpoint: "/api/sso/login",
  onSuccess: (session) => { saveSession(session); location.replace("/"); },  // your code
});
```

It reads the code (also from hash routes such as `#/sso?code=`), takes it out of
the address bar at once, posts it **once** however often it is called (React
StrictMode runs effects twice), and on a failure shows the message, or calls
your `onError(failure)` with `failure.reason`. Backends that set a session
cookie can leave out `onSuccess`: it then goes to `next` (default `/`).

Without the helper:

```js
// The code is in the #fragment, so it never reaches a server log.
const code = new URLSearchParams(location.hash.slice(1)).get("code");   // hash routing: location.hash.split("?")[1]
history.replaceState(null, "", location.pathname);                       // take it out of the address bar
const res = await fetch("/api/sso/login", {
  method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ code }),
});
const body = await res.json();
if (res.ok) {
  saveSession(body);            // your code: same as after a password login
  location.replace("/");
} else {
  showMessage(body.message);    // safe to show; switch on body.reason for a custom screen
}
```

Call it once per page load (React StrictMode runs effects twice; a code works
only once).

### 5. Test

Open the app from the SSO portal: you land signed in. Open the same link again:
it must fail with `INVALID_CODE`.

---

## on_login: signing the person in

`on_login(identity)` or `on_login(identity, request)`, async or plain. A plain
function runs in a worker thread under `add_sso` / `ahandle_redeem`, so a
blocking database call never stalls the event loop.

| `identity.` | |
|---|---|
| `email` | verified by the SSO, lower-case. Find the user by this. |
| `source` | the app that sent them (`sso_portal` for the portal) |
| `context` | data from the source app. **Untrusted**: validate it like user input. |
| `email_verified` | `True` once the person confirmed their email with the SSO; `None` from older SSO servers |
| `org_id`, `org_name`, `org_role` | the person's organization and role in the SSO, when they have one |
| `claims` | the whole verified token |

**Refusing:** raise one of these from `on_login`.

```python
raise NoAccount()                       # 404 NO_ACCOUNT
raise AccountDisabled()                 # 403 ACCOUNT_DISABLED
raise SignInRefused("Your trial has ended.", reason="TRIAL_ENDED", status=402,
                    upgrade_url="https://...")      # your own reason; extra fields go in the body
```

**Bugs:** any other exception becomes `500 SERVER_ERROR` with a general
message; the traceback goes to your logs, never to the browser. Your
framework's own `HTTPException` passes through unchanged.

---

## Errors your frontend sees

By default a failure answers JSON `{"reason", "message", "email"?, ...}` with
the status below. **No reason ever uses 401**, because many frontends treat
any 401 as "signed out".

| reason | status | when |
|---|---|---|
| `INVALID_CODE` | 400 | the link expired, was used already, or is broken |
| `NO_ACCOUNT` | 404 | your `on_login` has no account for this email |
| `ACCOUNT_DISABLED` | 403 | your `on_login` found the account switched off |
| `EMAIL_NOT_VERIFIED` | 403 | `require_verified_email` is on and the person hasn't confirmed their email |
| `SIGN_IN_REFUSED` | 403 | your `on_login` refused (your own `reason` replaces this) |
| `ACCESS_DENIED` | 403 | the SSO says this person may not open this app |
| `SSO_REJECTED` | 403 | the SSO's answer failed verification |
| `SSO_UNAVAILABLE` | 503 | the SSO is down or unreachable, or SSO isn't set up on this server |
| `SERVER_ERROR` | 500 | your `on_login` raised an error |
| `SOURCE_NOT_ALLOWED` | 403 | launch: the target app doesn't accept people from yours |
| `UNKNOWN_TARGET` | 404 | launch: no such app, or it's switched off |
| `TARGET_NOT_LAUNCHABLE` | 409 | launch: the target has no landing page set up |
| `INVALID_REQUEST` | 422 | launch: bad target, email or context |

`message` is always safe to show. The reasons never change between SDK
versions (`from sso_client import Reason`).

**Your own response format:** pass `on_error`. It gets a `SignInFailure` with
`reason`, `message`, `status`, `email`, `source`, plus `code` and `detail` for
your logs (never show `detail`).

```python
def on_error(failure):                  # or on_error(failure, request)
    return JSONResponse(status_code=200, content={
        "header": {"code": failure.status, "message": failure.message},
        "response": {"reason": failure.reason},
    })

add_sso(app, on_login=login_by_email, on_error=on_error)
```

Django:

```python
def sso_redeem(request):
    return handle_redeem(sso, json.loads(request.body or b"{}"), on_login=login_by_email,
                         on_error=lambda f: JsonResponse(f.to_dict(), status=f.status))
```

---

## Opening other apps

Your backend asks for a one-time link; your frontend opens it in a new tab.

**FastAPI:** give `add_sso` your auth dependency.

```python
def current_user_email(user=Depends(current_user)):     # your existing auth
    return user.email

def launch_context(target, from_browser):               # optional; async or plain, `request` optional
    return {"study_id": from_browser.get("study_id")}  # build it on the server, don't pass the browser's through

add_sso(app, on_login=login_by_email, current_user_email=current_user_email,
        launch_context=launch_context, prefix="/api")
# POST /api/sso/open  {"target": "persona_ai", "context": {...}}  ->  {"launch_url", "expires_in"}
```

**Let the server pick the app (0.7.1):** add one line per app to `.env` and the
browser sends a short name (the part after `SSO_TARGET_`, lower-case) instead of a client ID. The same frontend build then
works on staging and production, and any other name is refused (`404 UNKNOWN_TARGET`)
before the SSO is asked. `launch_context` gets the name.

```
SSO_TARGET_INSIGNAI=insignai_staging
SSO_TARGET_ENSPEAK=enspeak_staging
```
```js
openApp("insignai", { endpoint: "/api/sso/open", headers: authHeaders() });
```

Or pass `targets={"insignai": "insignai_staging"}` to `add_sso`. Without either,
the browser sends the client ID, as before.

From your own routes: `url = await sso.alaunch_url("persona_ai", user.email, context)`
(`sso` is what `add_sso` returned).

**Other apps:** `handle_launch(sso, target, user.email, context)` returns
`{"launch_url", "expires_in"}` or the error, like `handle_redeem`. Or call
`sso.launch_url(target, email, context)` and catch `LaunchError`.

**Browser:** with `sso-landing.js`, from the click handler:

```js
import { openApp } from "./sso-landing.js";

button.onclick = async () => {
  const result = await openApp("persona_ai", { headers: authHeaders(), context: { study_id: 12 } });
  if (!result.ok) showMessage(result.message);
};
```

It opens the tab inside the click (popup blockers allow that), cuts the new
tab's link back to your page (`opener`), and closes it again if the launch is
refused. Without the helper:

```js
const tab = window.open("about:blank", "_blank");
const res = await fetch("/api/sso/open", { method: "POST", headers: {...}, body: JSON.stringify({ target: "persona_ai" }) });
const body = await res.json();
if (!res.ok) { tab.close(); showMessage(body.message); return; }
tab.opener = null;
tab.location.replace(body.launch_url);
```

---

## Settings

| Setting | |
|---|---|
| `SSO_CLIENT_ID` | required |
| `SSO_CLIENT_PRIVATE_KEY_PATH` or `SSO_CLIENT_PRIVATE_KEY` | required: a file, or the PEM text (on one line with `\n`, quoted or not) |
| `SSO_ORCHESTRATOR_URL` | required: the SSO's base URL; every endpoint comes from it |
| `SSO_REQUIRE_VERIFIED_EMAIL` | `true`: refuse people who haven't confirmed their email with the SSO |
| `SSO_ALLOW_HTTP` | `true`: allow http to an SSO on another machine (private network only) |
| `SSO_ORCHESTRATOR_PUBLIC_KEY_PATH` | pin the SSO's public key instead of fetching it |
| `SSO_HTTP_TIMEOUT_SECONDS` | default 10 |
| `SSO_TARGET_<NAME>` | one per app `/sso/open` may open: `SSO_TARGET_INSIGNAI=insignai_staging` lets the browser send `insignai` (see [Opening other apps](#opening-other-apps)) |
| `SSO_AUDIENCE`, `SSO_ORCHESTRATOR_ISSUER`, `SSO_JWKS_URI` | only if your SSO server changed its defaults |
| `SSO_LAUNCH_ENDPOINT`, `SSO_REDEEM_ENDPOINT`, `SSO_CONFIG_URI` | instead of `SSO_ORCHESTRATOR_URL` (older `.env` blocks) |

**Where they come from:**

- `add_sso(app, ...)`: the `SSO_*` lines of `./.env` (`env_file=` to change), then the environment.
- `add_sso(app, ..., settings=your_settings)`: a dict or any object with attributes (a
  pydantic settings class, a config module, a secrets dict). Lower-case names
  and pydantic `SecretStr` work.
- `LaunchClient.from_config(source)`: the same, for any app; `from_config()` reads the environment.
- `LaunchClient.from_settings(client_id=..., private_key=..., orchestrator_url=...)`: plain values.

**If SSO isn't set up on a server**, `add_sso` doesn't stop the app: it logs
`sso_client: SSO is off on this server: <what is missing>` once, and the SSO
routes answer `503 SSO_UNAVAILABLE` while everything else works. Pass
`required=True` to refuse to start instead (recommended in production). Outside
FastAPI, `LazyLaunchClient(LaunchClient.from_config)` behaves the same way.

A bad key or setting is found when the app starts (logged, or a startup error
with `required=True`), with a message naming it, not at the first sign-in.
Keys are never shown in errors, logs or `repr()`.

---

## Security

- **Your private key** is made on your machine by `setup`; only the public key
  is sent. The SDK refuses RSA keys under 2048 bits.
- **Every request to the SSO is signed** with a short-lived assertion (single use),
  reading its config and public keys included: the SSO shows those to registered
  apps only, and answers anyone else as if the page didn't exist.
- **The SSO's answer is verified** before your `on_login` runs: RS256 signature,
  issuer, audience = your app (a token meant for another app is refused),
  expiry (30 s clock leeway). `sso-client check` reports a server clock that is off.
- **https only.** The SDK refuses plain http to any machine but this one
  (`localhost`). For an SSO on a private network, set `SSO_ALLOW_HTTP=true`
  (or `setup --allow-http`); the SDK logs a warning at startup.
- **The SSO's public key** is fetched over https from `SSO_ORCHESTRATOR_URL`,
  before the code is spent. When the SSO moves to a new key (a new `kid` in its
  key set), the SDK fetches the keys again (at most every 10 s), so a key
  change needs no change in your app.
- **Setup codes** work once, for 24 hours, and only register a key for their
  own app. A new code ends the app's earlier unused one. Share one like a password.
- **A new app key** (`setup --rotate-key`) doesn't cut off servers still using
  the old one: the SSO accepts both for 24 hours. If a private key leaked, an SSO
  admin revokes the old key at once in the app's Setup panel.
- **Launch codes** live 60 s and work once. A failed connection is retried
  once (the request was never sent); nothing else is retried. Codes are never logged.
- **Confirmed emails:** set `SSO_REQUIRE_VERIFIED_EMAIL=true` (or
  `add_sso(..., require_verified_email=True)`) to sign in only people who have
  confirmed their email with the SSO.
- **`context` is untrusted** on the receiving side. Build it on the server
  (`launch_context`) when sending.

---

## Reference

**`LaunchClient`**: build once, share everywhere (thread-safe; one HTTP
connection pool without keep-alive). `close()` or `with` when done.

| Method | |
|---|---|
| `redeem(code)` / `await aredeem(code)` | → `Identity` |
| `create_launch(target, email, context=None)` / `await acreate_launch(...)` | → `LaunchResult(launch_url, expires_in)` |
| `launch_url(...)` / `await alaunch_url(...)` | → the URL |
| `verify_identity_token(token)` | → `Identity` |

**Errors** (all `LaunchError`, with `.reason`, `.http_status`, `.user_message`,
and `.code` / `.message` for logs): `LaunchConfigError` (settings),
`InvalidLaunchCode`, `EmailNotVerified`, `LaunchRejected` (the SSO refused, or
its answer didn't verify), `OrchestratorUnavailable` (network or 5xx: safe to retry later).

**Logging:** everything goes to the `sso_client` logger. Failures are logged
with their reason, code, email and source: `ERROR` for `SSO_UNAVAILABLE` and
`SERVER_ERROR` (your side to fix), `WARNING` for the rest.

### Other languages

- **PHP:** [`connectors/php/SsoClient.php`](connectors/php/README.md), one file
  (PHP 7.2+, openssl and curl). The same setup code, `.env` block, reasons and
  JSON answers as this SDK: `php SsoClient.php setup --code ...`, then
  `SsoClient::serveRedeem(fn)` in a POST endpoint.
- **Any frontend:** [`connectors/js/sso-landing.js`](connectors/js/sso-landing.js),
  for the `/sso` page and for opening other apps.
- **Anything else:** the HTTP contract below.

### Raw HTTP contract (apps not in Python)

- `POST {orchestrator}/sso/setup` `{setup_code, public_key_pem, landing_url}` → `{client_id, project_name, fingerprint, landing_url, allowed_sources, config}` (no assertion: the setup code is the credential; `config` is the same as `/sso/config`)
- `GET {orchestrator}/sso/config` and `GET {orchestrator}/sso/jwks.json`, with the header `Authorization: Bearer <client_assertion>` → the config and the SSO's public keys. Without a valid assertion: `404`.
- `POST {orchestrator}/sso/launch` `{client_assertion, target, email, context?}` → `{launch_url, expires_in}`
- `POST {orchestrator}/sso/redeem` `{client_assertion, code}` → `{identity_token, email, source, context, expires_in}`
- `client_assertion`: RS256 JWT `{iss: client_id, sub: client_id, aud: "orchestrator", iat, exp (≤ 10 min), jti (unique)}` signed with your private key.
- `identity_token`: RS256 JWT, header `kid`, claims `{iss: "orchestrator", aud: <your client_id>, sub: email, email, src, ctx, iat, exp, jti}`, plus `email_verified`, `org_id`, `org_name`, `org_role` when known. Verify it with the key from `/sso/jwks.json` (by `kid`) or `/sso/config` (`orchestrator_public_key_pem`).
- Errors: `{"detail": {"code": "...", "message": "..."}}`.

---

## Upgrading from 0.7.0

Swap the file and the line in `requirements.txt`, reinstall, restart. No code or
`.env` changes. New and optional: `SSO_TARGET_<NAME>` lines / `targets=`, so the
server picks the app that `/sso/open` opens.

## Upgrading from 0.6

Swap the file and the line in `requirements.txt`, reinstall, restart, and run
`sso-client check`. No code or `.env` changes.

What changed:

- **The SSO's config and public keys are for registered apps only.** 0.7 signs
  its requests for `/sso/config` and `/sso/jwks.json` with the app's key, as it
  already did for launch and redeem. An SSO server that requires this
  (`DISCOVERY_ACCESS=signed`, its default) answers 0.6 and older with 404, so
  their sign-ins fail there: update every app before such a server goes live.
  0.7 still works with older SSO servers.
- **`setup --code`** gets the SSO's config in the setup answer, so it makes no
  unsigned request at all.
- **Installed from a wheel file** instead of the GitHub URL (the repo is private).

## Upgrading from 0.5

Existing code keeps working: `LaunchClient(...)`, `from_settings`, `from_env`,
`redeem`, `launch_url`, the error classes and their `.code` values, and `.env`
blocks written by older `setup` runs.

What changed:

- **`setup --code`** registers the app with a one-time setup code from the SSO
  portal, so developers no longer need an SSO admin's password.
- **`add_sso` error responses** are now `{"reason", "message", ...}` with the
  statuses in [the table](#errors-your-frontend-sees). Before: `{"detail": {"code", "message"}}`,
  and `401` when the SSO's answer didn't verify (now `403 SSO_REJECTED`). A
  missing code is now `400 INVALID_CODE` (was `422`). Pass `on_error` to keep
  your own format.
- **`add_sso` no longer stops the app** when SSO isn't set up; see `required=True`.
- **`on_login`** may be async and may leave out `request`.
- **http to another machine is refused** unless `SSO_ALLOW_HTTP=true`
  (or `allow_http=True` in `from_settings`). `localhost` is fine.
- **A bad private key fails when the client is built** (`LaunchConfigError`,
  code `config_private_key`), not at the first request.
- **`setup` writes a shorter `.env` block** (`SSO_ORCHESTRATOR_URL` instead of each
  endpoint, and no saved SSO key unless `--pin-orchestrator-key`). Old blocks still work.

---

## Developing the SDK

```bash
pip install -e ".[test]"
pytest
```

The tests run against an in-process fake SSO server (`tests/conftest.py`), with
no network. The connectors have their own:

```bash
php connectors/php/tests/run_tests.php        # PHP 7.2+ with openssl and curl
cd connectors/js && node --test               # Node 18+
```

## Releasing a version

1. Set the new version in **both** `pyproject.toml` and `sso_client/__init__.py`,
   and add an "Upgrading from ..." note above if apps must do anything.
2. Run the tests (`pytest`, and the connector tests if a connector changed).
3. Build the file apps install:
   ```bash
   pip install build
   python -m build --wheel        # -> dist/sso_client-X.Y.Z-py3-none-any.whl
   ```
4. Commit, tag `vX.Y.Z`, push the tag, and attach the `.whl` (and
   `connectors/php/SsoClient.php` if it changed) to the GitHub release.
5. Put the files on the SSO server, so super admins can download them from an
   app's Integration setup: on the portal, **Access management → SDK → Upload
   file**, once per changed file (`dist/sso_client-X.Y.Z-py3-none-any.whl`,
   and `connectors/php/SsoClient.php`, `connectors/js/sso-landing.js` or
   `sso-landing.d.ts` if they changed). No deploy needed; the new wheel is
   offered at once and **Make current** there goes back a version.
6. In each app: replace the file in `vendor/` (PHP apps: `SsoClient.php`),
   change the version in `requirements.txt`, `pip install -r requirements.txt`,
   restart, and run `sso-client check` (PHP: `php SsoClient.php check`).

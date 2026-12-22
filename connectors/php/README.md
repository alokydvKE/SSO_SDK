# SSO for PHP apps

`SsoClient.php` is one file: copy it into your backend folder. It needs
PHP 7.2 or newer with the `openssl` and `curl` extensions, and no Composer.
It works like the Python SDK (`sso-client` 0.7): the same setup code, `.env`
block, error reasons and JSON answers.

## 1. Set up (once)

Get a **setup code** from an SSO super admin (the app's Setup panel in the SSO
portal, **Get setup code**). It works once, for 24 hours. In your backend folder:

```bash
php SsoClient.php setup --code <setup code> --app-url https://my-app.com \
    --orchestrator https://<sso host>/auth_orchestrator
php SsoClient.php check
```

`setup` makes a key pair in `keys/`, sends only the public key, sets the landing
page to `<app-url>/sso` and writes three lines into `.env`:

```bash
SSO_CLIENT_ID=my_app
SSO_CLIENT_PRIVATE_KEY_PATH=./keys/my_app_private.pem
SSO_ORCHESTRATOR_URL=https://<sso host>/auth_orchestrator
```

Keep `keys/` and `.env` out of git, and out of the web root (or deny them in
your web server). Options: `--landing-path "#/sso"` for hash-routed frontends,
`--rotate-key` for a new key pair (with a new setup code), `--env-file`,
`--keys-dir`, `--allow-http` (SSO on a private network only).

`check` tests everything without signing anyone in: settings, the SSO server,
this server's clock, the SSO's key, and that the SSO accepts your key.

## 2. Backend: the sign-in endpoint

A POST endpoint that the `/sso` page calls, e.g. `api/sso/login.php`. You write
one function: find the person by email and do what your password login does.

```php
<?php
require __DIR__ . '/../../SsoClient.php';
session_start();

SsoClient::serveRedeem(function (array $identity) {
    $user = find_user_by_email($identity['email']);    // your code
    if (!$user) {
        throw SsoRefused::noAccount();                   // 404 NO_ACCOUNT
    }
    if (!$user['active']) {
        throw SsoRefused::accountDisabled();             // 403 ACCOUNT_DISABLED
    }
    session_regenerate_id(true);
    $_SESSION['user_id'] = $user['id'];
    return ['ok' => true];                               // sent as JSON
});
```

`$identity` has `email` (verified by the SSO, lower-case), `source` (the app that
sent them, `sso_portal` for the portal), `context` (data from that app:
**untrusted**, validate it), `email_verified` and `claims`.

Never create accounts here. Refuse with your own reason and fields:
`throw new SsoRefused('Your trial has ended.', 'TRIAL_ENDED', 402, ['upgrade_url' => '...'])`.
Any other exception becomes `500 SERVER_ERROR`; the details go to your error log,
never to the browser.

The client finds its settings in the environment, then in `.env` (the one in
`SSO_ENV_FILE`, the current folder, or next to `SsoClient.php`). Elsewhere, pass
your own: `SsoClient::serveRedeem($fn, SsoClient::fromEnv('/path/to/.env'))`.

**Frameworks** (Laravel, Slim, Symfony...): build the client once and use the
methods that return `[status, body]`:

```php
$sso = SsoClient::fromEnv(base_path('.env'));
[$status, $body] = $sso->signIn($request->input('code'), $onLogin);
return response()->json($body, $status);
```

## 3. Frontend: the `/sso` page

A public page at the landing URL. With
[`sso-landing.js`](../js/sso-landing.js):

```html
<script type="module">
  import { handleLanding } from "/js/sso-landing.js";
  handleLanding({ endpoint: "/api/sso/login.php", next: "/dashboard.php", loginUrl: "/login.php" });
</script>
```

With a PHP session cookie there is nothing to store: it goes to `next` once
signed in, or shows the message (with a link to your login page) if not.

## 4. Optional: open another app

```php
// api/sso/open.php
SsoClient::serveLaunch(function () { return $_SESSION['email'] ?? null; });
```

```js
import { openApp } from "/js/sso-landing.js";
button.onclick = () => openApp("persona_ai", { endpoint: "/api/sso/open.php" });
```

The target app must accept yours: an SSO super admin adds your app id under
**Apps that can open this one** in the target's Setup panel.

## Settings

| Setting | |
|---|---|
| `SSO_CLIENT_ID`, `SSO_CLIENT_PRIVATE_KEY_PATH`, `SSO_ORCHESTRATOR_URL` | written by `setup` |
| `SSO_CLIENT_PRIVATE_KEY` | the key text itself (one line with `\n` works), e.g. a host secret, instead of the file |
| `SSO_REQUIRE_VERIFIED_EMAIL` | `true`: refuse people who haven't confirmed their email with the SSO |
| `SSO_ALLOW_HTTP` | `true`: http to an SSO on another machine (private network only) |
| `SSO_CACHE_DIR` | where the SSO's public keys are kept between requests (default: the system temp folder) |
| `SSO_HTTP_TIMEOUT_SECONDS` | default 10 |

## Security

- Your private key is made on your server and never leaves it.
- Every request to the SSO is signed with a short-lived, single-use assertion,
  reading its config and public keys included: the SSO shows those to
  registered apps only (anyone else gets 404). `setup` needs no signature:
  the setup code is the proof, and the config comes back with it.
- The SSO's answer is verified before your function runs: RS256 signature,
  issuer, audience (a token for another app is refused), expiry.
- https only, except to `localhost` or with `SSO_ALLOW_HTTP=true`.
- The SSO's keys are fetched from it and kept in a cache file signed with a
  secret derived from your private key, so a key planted in that file is
  ignored. When the SSO changes keys, the new one is fetched (at most every 10 s).

## Updating

Copy the new `SsoClient.php` over the old one and run `php SsoClient.php check`.
`.env` and `keys/` stay as they are; no new setup code is needed.

## Tests

```bash
php connectors/php/tests/run_tests.php
```

They run a stand-in SSO server and a small app with PHP's built-in server.

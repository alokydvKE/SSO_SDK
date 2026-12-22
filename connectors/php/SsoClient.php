<?php
/**
 * sso-client for PHP: sign people in when the SSO portal (or another app)
 * opens yours, and open other apps signed in.
 *
 * One file, no Composer. PHP 7.2+ with the openssl and curl extensions. It
 * uses the same settings, .env block, error reasons and JSON answers as the
 * Python SDK (sso-client 0.7), so the /sso landing page and sso-landing.js
 * work with a PHP backend unchanged.
 *
 * 1. Set up, once, in the backend folder, with a setup code from the app's
 *    Setup panel in the SSO portal:
 *
 *      php SsoClient.php setup --code <setup code> --app-url https://my-app.com \
 *          --orchestrator https://sso.example.com/auth_orchestrator
 *      php SsoClient.php check
 *
 * 2. Being opened. A POST endpoint, e.g. api/sso/login.php:
 *
 *      require __DIR__ . '/../../SsoClient.php';
 *      SsoClient::serveRedeem(function (array $identity) {
 *          $user = find_user_by_email($identity['email']);   // your code
 *          if (!$user) throw SsoRefused::noAccount();
 *          if (!$user['active']) throw SsoRefused::accountDisabled();
 *          return start_session_for($user);                   // what your login answers
 *      });
 *
 * 3. Opening another app (optional). api/sso/open.php:
 *
 *      SsoClient::serveLaunch(function () { return $_SESSION['email'] ?? null; });
 *
 * Frameworks (Laravel, Slim, Symfony...): use $sso->signIn($code, $onLogin) and
 * $sso->launch($target, $email, $context), which return [status, body].
 *
 * Settings, from the environment or the .env that setup writes (next to this
 * file, or in the current folder, or SsoClient::fromEnv('/path/to/.env')):
 *   SSO_CLIENT_ID, SSO_CLIENT_PRIVATE_KEY_PATH (or SSO_CLIENT_PRIVATE_KEY), SSO_ORCHESTRATOR_URL
 *   optional: SSO_ALLOW_HTTP, SSO_REQUIRE_VERIFIED_EMAIL, SSO_HTTP_TIMEOUT_SECONDS, SSO_CACHE_DIR,
 *             SSO_AUDIENCE, SSO_ORCHESTRATOR_ISSUER, SSO_REDEEM_ENDPOINT, SSO_LAUNCH_ENDPOINT,
 *             SSO_JWKS_URI, SSO_ORCHESTRATOR_PUBLIC_KEY_PATH (a pinned key; leave it out)
 */

/**
 * A sign-in or launch that failed. $reason is a stable word for your
 * frontend (see SsoClient::REASONS), userMessage() is safe to show, and
 * getMessage() / $cause are for your logs only.
 */
class SsoError extends RuntimeException
{
    /** @var string */
    public $reason;
    /** @var string the precise cause, e.g. invalid_client */
    public $cause;
    /** @var int suggested HTTP status (never 401) */
    public $status;
    /** @var string|null the person's email, once the SSO has verified it */
    public $email;

    public function __construct(string $reason, string $detail, string $cause = '', ?string $email = null)
    {
        parent::__construct($detail);
        $this->reason = $reason;
        $this->cause = $cause !== '' ? $cause : strtolower($reason);
        $this->status = SsoClient::describeReason($reason)[0];
        $this->email = $email;
    }

    public function userMessage(): string
    {
        return SsoClient::describeReason($this->reason)[1];
    }

    /** The JSON body your endpoint answers with: {reason, message, email?}. */
    public function toArray(): array
    {
        $body = ['reason' => $this->reason, 'message' => $this->userMessage()];
        if ($this->email) {
            $body['email'] = $this->email;
        }
        return $body;
    }
}

/**
 * Throw from your on-login function to refuse a sign-in. Give your own
 * $reason (an upper-case word your frontend knows, e.g. TRIAL_ENDED) and a
 * message for the person, or use noAccount() / accountDisabled().
 */
class SsoRefused extends RuntimeException
{
    /** @var string */
    public $reason;
    /** @var int */
    public $status;
    /** @var array more JSON fields for your frontend, e.g. a support link */
    public $extra;

    public function __construct(?string $message = null, string $reason = 'SIGN_IN_REFUSED', ?int $status = null, array $extra = [])
    {
        $described = SsoClient::describeReason($reason);
        parent::__construct($message !== null && $message !== '' ? $message : $described[1]);
        $this->reason = $reason;
        $this->status = $status ?: $described[0];
        $this->extra = $extra;
    }

    public static function noAccount(?string $message = null): self
    {
        return new self($message, 'NO_ACCOUNT');
    }

    public static function accountDisabled(?string $message = null): self
    {
        return new self($message, 'ACCOUNT_DISABLED');
    }
}

final class SsoClient
{
    const VERSION = '0.7.0';
    const ASSERTION_TTL_SECONDS = 300;
    const CLOCK_LEEWAY_SECONDS = 30;
    /** The orchestrator's keys are fetched again, at most this often, when a token has a key id we don't know. */
    const KEY_REFRESH_MIN_SECONDS = 10;
    /** ...and at least this often anyway. */
    const KEY_CACHE_SECONDS = 3600;
    const MIN_RSA_KEY_BITS = 2048;
    const NEW_KEY_BITS = 2048;
    const LOCAL_HOSTS = ['localhost', '127.0.0.1', '::1', '[::1]'];
    const CLIENT_ID_PATTERN = '/^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$/';
    const CODE_PATTERN = '/^[A-Za-z0-9_-]{20,200}$/';
    /** The same markers as the Python SDK, so either tool refreshes the block. */
    const BEGIN_MARK = '# >>> sso-client init >>>';
    const END_MARK = '# <<< sso-client init <<<';

    /** reason => [suggested HTTP status, message that is safe to show]. No reason uses 401. */
    const REASONS = [
        'INVALID_CODE' => [400, 'This sign-in link has expired or was already used. Go back and open the app again.'],
        'NO_ACCOUNT' => [404, "There's no account for this email in this app yet. Ask your admin to add you."],
        'ACCOUNT_DISABLED' => [403, 'Your account in this app is switched off. Ask your admin.'],
        'EMAIL_NOT_VERIFIED' => [403, 'Confirm your email first: use the link in your invite email, then try again.'],
        'SIGN_IN_REFUSED' => [403, "You can't sign in to this app right now. Ask your admin."],
        'ACCESS_DENIED' => [403, "You don't have access to this app. Ask your admin."],
        'SSO_REJECTED' => [403, "We couldn't verify this sign-in. Please sign in with your password."],
        'SSO_UNAVAILABLE' => [503, "Single sign-on isn't available right now. Try again in a moment, or sign in with your password."],
        'SERVER_ERROR' => [500, 'Something went wrong while signing you in. Please try again.'],
        'SOURCE_NOT_ALLOWED' => [403, "This app isn't allowed to open that app. Ask your admin."],
        'UNKNOWN_TARGET' => [404, "That app isn't available."],
        'TARGET_NOT_LAUNCHABLE' => [409, "That app can't be opened this way yet. Ask your admin."],
        'INVALID_REQUEST' => [422, "That request isn't valid."],
    ];

    /** The orchestrator's error codes, by reason. */
    const CODE_REASONS = [
        'invalid_or_expired_code' => 'INVALID_CODE',
        'access_denied' => 'ACCESS_DENIED',
        'email_not_verified' => 'EMAIL_NOT_VERIFIED',
        'source_not_allowed' => 'SOURCE_NOT_ALLOWED',
        'unknown_target' => 'UNKNOWN_TARGET',
        'target_not_launchable' => 'TARGET_NOT_LAUNCHABLE',
        'invalid_target' => 'INVALID_REQUEST',
        'invalid_email' => 'INVALID_REQUEST',
        'invalid_context' => 'INVALID_REQUEST',
        'context_too_large' => 'INVALID_REQUEST',
        'invalid_request' => 'INVALID_REQUEST',
        'invalid_identity_token' => 'SSO_REJECTED',
        // This app isn't accepted by the orchestrator: a setup problem, not the person's.
        'invalid_client' => 'SSO_UNAVAILABLE',
        'assertion_replayed' => 'SSO_UNAVAILABLE',
        'signing_unavailable' => 'SSO_UNAVAILABLE',
    ];

    /** @var string */
    private $clientId;
    /** @var resource|object the app's private key */
    private $privateKey;
    /** @var string signs the key cache, so nobody without the private key can plant a key in it */
    private $cacheSecret;
    /** @var string */
    private $orchestratorUrl;
    /** @var string */
    private $redeemEndpoint;
    /** @var string */
    private $launchEndpoint;
    /** @var string */
    private $jwksUri;
    /** @var string */
    private $audience;
    /** @var string */
    private $issuer;
    /** @var bool */
    private $allowHttp;
    /** @var bool */
    private $requireVerifiedEmail;
    /** @var float */
    private $timeout;
    /** @var string */
    private $cacheDir;
    /** @var resource|object|null */
    private $pinnedKey;
    /** @var array<string,string>|null kid => PEM */
    private $keys;
    /** @var int */
    private $keysAt = 0;

    /**
     * @param array $settings client_id, private_key or private_key_path, orchestrator_url;
     *   optional allow_http, require_verified_email, timeout, cache_dir, audience,
     *   orchestrator_issuer, redeem_endpoint, launch_endpoint, jwks_uri,
     *   orchestrator_public_key or orchestrator_public_key_path
     */
    public function __construct(array $settings)
    {
        $get = function ($name) use ($settings) {
            return isset($settings[$name]) && $settings[$name] !== '' ? $settings[$name] : null;
        };
        $this->clientId = trim((string) $get('client_id'));
        if (!preg_match(self::CLIENT_ID_PATTERN, $this->clientId)) {
            throw self::configError('SSO_CLIENT_ID is missing, or not a valid app id', 'config_client_id');
        }
        $this->allowHttp = self::flag($get('allow_http'));
        $this->requireVerifiedEmail = self::flag($get('require_verified_email'));
        $this->timeout = max(1.0, (float) ($get('timeout') ?: 10));
        $this->audience = (string) ($get('audience') ?: 'orchestrator');
        $this->issuer = (string) ($get('orchestrator_issuer') ?: 'orchestrator');

        $base = rtrim((string) $get('orchestrator_url'), '/');
        $this->orchestratorUrl = $base;
        $this->redeemEndpoint = (string) ($get('redeem_endpoint') ?: ($base !== '' ? $base . '/sso/redeem' : ''));
        $this->launchEndpoint = (string) ($get('launch_endpoint') ?: ($base !== '' ? $base . '/sso/launch' : ''));
        $this->jwksUri = (string) ($get('jwks_uri') ?: ($base !== '' ? $base . '/sso/jwks.json' : ''));
        if ($this->redeemEndpoint === '' && $this->launchEndpoint === '') {
            throw self::configError('SSO_ORCHESTRATOR_URL is not set', 'config_endpoints');
        }
        $urls = [
            'SSO_ORCHESTRATOR_URL' => $base,
            'SSO_REDEEM_ENDPOINT' => $this->redeemEndpoint,
            'SSO_LAUNCH_ENDPOINT' => $this->launchEndpoint,
            'SSO_JWKS_URI' => $this->jwksUri,
        ];
        foreach ($urls as $name => $url) {
            if ($url !== '') {
                self::checkUrl($name, $url, $this->allowHttp);
            }
        }

        $pem = self::pemText((string) $get('private_key'));
        if ($pem === '' && $get('private_key_path') !== null) {
            $pem = self::readFile((string) $get('private_key_path'), 'private key');
        }
        $this->privateKey = self::loadPrivateKey($pem);
        $this->cacheSecret = hash('sha256', "sso-client key cache\0" . $pem, true);

        $pinned = self::pemText((string) $get('orchestrator_public_key'));
        if ($pinned === '' && $get('orchestrator_public_key_path') !== null) {
            $pinned = self::readFile((string) $get('orchestrator_public_key_path'), 'orchestrator public key');
        }
        $this->pinnedKey = null;
        if ($pinned !== '') {
            $key = openssl_pkey_get_public($pinned);
            if ($key === false) {
                throw self::configError('The orchestrator public key is not a valid PEM public key', 'config_public_key');
            }
            $this->pinnedKey = $key;
        }
        $this->cacheDir = (string) ($get('cache_dir') ?: sys_get_temp_dir());
        if ($this->allowHttp) {
            error_log('sso-client: http is allowed for non-local orchestrator URLs (SSO_ALLOW_HTTP); use it only on a private network');
        }
    }

    /**
     * A client from the SSO_* settings: real environment variables first, then
     * the .env file. Relative *_PATH values are read from the .env's folder.
     * $envFile defaults to SSO_ENV_FILE, then ./.env, then the .env next to this file.
     */
    public static function fromEnv(?string $envFile = null, array $overrides = []): self
    {
        $file = self::findEnvFile($envFile);
        $values = $file !== null ? self::envFileValues($file) : [];
        $get = function ($name) use ($values, $file) {
            $value = self::realEnv($name);
            if ($value === null && isset($values[$name]) && $values[$name] !== '') {
                $value = $values[$name];
                if (substr($name, -5) === '_PATH' && !self::isAbsolutePath($value)) {
                    $value = dirname($file) . DIRECTORY_SEPARATOR . $value;
                }
            }
            return $value;
        };
        $settings = [
            'client_id' => $get('SSO_CLIENT_ID'),
            'private_key' => $get('SSO_CLIENT_PRIVATE_KEY'),
            'private_key_path' => $get('SSO_CLIENT_PRIVATE_KEY_PATH'),
            'orchestrator_url' => $get('SSO_ORCHESTRATOR_URL'),
            'redeem_endpoint' => $get('SSO_REDEEM_ENDPOINT'),
            'launch_endpoint' => $get('SSO_LAUNCH_ENDPOINT'),
            'jwks_uri' => $get('SSO_JWKS_URI'),
            'audience' => $get('SSO_AUDIENCE'),
            'orchestrator_issuer' => $get('SSO_ORCHESTRATOR_ISSUER'),
            'orchestrator_public_key' => $get('SSO_ORCHESTRATOR_PUBLIC_KEY'),
            'orchestrator_public_key_path' => $get('SSO_ORCHESTRATOR_PUBLIC_KEY_PATH'),
            'allow_http' => $get('SSO_ALLOW_HTTP'),
            'require_verified_email' => $get('SSO_REQUIRE_VERIFIED_EMAIL'),
            'timeout' => $get('SSO_HTTP_TIMEOUT_SECONDS'),
            'cache_dir' => $get('SSO_CACHE_DIR'),
        ];
        return new self(array_merge($settings, $overrides));
    }

    public function clientId(): string
    {
        return $this->clientId;
    }

    /** [suggested HTTP status, user message] for a reason; your own reasons get 403. */
    public static function describeReason(string $reason): array
    {
        return isset(self::REASONS[$reason]) ? self::REASONS[$reason] : self::REASONS['SIGN_IN_REFUSED'];
    }

    // ------------------------------------------------------------------
    // Being opened: the landing page's code -> the person's verified identity
    // ------------------------------------------------------------------

    /**
     * Swap a one-time launch code for the person's verified identity:
     * ['email', 'source', 'context', 'email_verified', 'claims'].
     * @param mixed $code
     * @throws SsoError
     */
    public function redeem($code): array
    {
        if ($this->redeemEndpoint === '') {
            throw self::configError('The redeem endpoint is not configured', 'config_endpoints');
        }
        $code = is_string($code) ? trim($code) : '';
        if (!preg_match(self::CODE_PATTERN, $code)) {
            throw new SsoError('INVALID_CODE', 'The sign-in link is not valid', 'invalid_or_expired_code');
        }
        // Make sure the answer can be verified before the single-use code is spent.
        $this->keyFor(null);

        $body = $this->post($this->redeemEndpoint, function () use ($code) {
            return ['client_assertion' => $this->buildClientAssertion(), 'code' => $code];
        });
        $token = isset($body['identity_token']) ? $body['identity_token'] : null;
        if (!is_string($token) || $token === '') {
            throw new SsoError('SSO_UNAVAILABLE', 'The orchestrator returned no identity token', 'bad_response');
        }
        $identity = $this->verifyIdentityToken($token);
        if ($this->requireVerifiedEmail && $identity['email_verified'] !== true) {
            throw new SsoError('EMAIL_NOT_VERIFIED', $identity['email'] . ' has not confirmed their email with the SSO',
                'email_not_verified', $identity['email']);
        }
        return $identity;
    }

    /** @throws SsoError */
    public function verifyIdentityToken(string $token): array
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            throw self::rejected('Identity token is malformed');
        }
        $header = json_decode(self::b64urlDecode($parts[0]), true);
        if (!is_array($header) || !isset($header['alg']) || $header['alg'] !== 'RS256') {
            throw self::rejected('Identity token is not signed with RS256');
        }
        $kid = isset($header['kid']) && is_string($header['kid']) ? $header['kid'] : null;
        $signed = $parts[0] . '.' . $parts[1];
        $signature = self::b64urlDecode($parts[2]);

        if (!self::verifySignature($signed, $signature, $this->keyFor($kid))) {
            // The orchestrator may have moved to a new key: fetch its keys once more.
            $key = $this->keyFor($kid, true);
            if ($key === null || !self::verifySignature($signed, $signature, $key)) {
                throw self::rejected('Identity token signature is invalid');
            }
        }

        $json = self::b64urlDecode($parts[1]);
        $object = json_decode($json);
        $claims = json_decode($json, true);
        if (!($object instanceof stdClass) || !is_array($claims)) {
            throw self::rejected('Identity token claims are not a JSON object');
        }
        foreach (['exp', 'iat', 'iss', 'aud', 'sub', 'email', 'jti'] as $name) {
            if (!array_key_exists($name, $claims)) {
                throw self::rejected("Identity token has no $name");
            }
        }
        if ($claims['iss'] !== $this->issuer) {
            throw self::rejected('Identity token has the wrong issuer');
        }
        $audiences = is_array($claims['aud']) ? $claims['aud'] : [$claims['aud']];
        if (!in_array($this->clientId, $audiences, true)) {
            throw self::rejected('Identity token is for another app');
        }
        $now = time();
        if ((!is_int($claims['exp']) && !is_float($claims['exp'])) || $claims['exp'] + self::CLOCK_LEEWAY_SECONDS < $now) {
            throw self::rejected('Identity token has expired');
        }
        if ((!is_int($claims['iat']) && !is_float($claims['iat'])) || $claims['iat'] - self::CLOCK_LEEWAY_SECONDS > $now) {
            throw self::rejected("Identity token is issued in the future: check this server's clock");
        }
        if (isset($claims['nbf']) && (!is_numeric($claims['nbf']) || $claims['nbf'] - self::CLOCK_LEEWAY_SECONDS > $now)) {
            throw self::rejected('Identity token is not valid yet');
        }
        $email = $claims['email'];
        if (!is_string($email) || strpos($email, '@') === false || $email !== $claims['sub']) {
            throw self::rejected('Identity token has no valid email');
        }
        $source = isset($claims['src']) ? $claims['src'] : null;
        $hasContext = isset($object->ctx);
        if (!is_string($source) || ($hasContext && !($object->ctx instanceof stdClass))) {
            throw self::rejected('Identity token has an invalid src or ctx');
        }
        return [
            'email' => strtolower(trim($email)),
            'source' => $source,
            'context' => $hasContext ? $claims['ctx'] : [],
            'email_verified' => isset($claims['email_verified']) && $claims['email_verified'] === true,
            'claims' => $claims,
        ];
    }

    // ------------------------------------------------------------------
    // Opening another app
    // ------------------------------------------------------------------

    /**
     * A one-time link that opens $target signed in as $email:
     * ['launch_url' => ..., 'expires_in' => seconds]. Build $context on your
     * server (an array of key => value); the target treats it as untrusted.
     * @throws SsoError
     */
    public function createLaunch(string $target, string $email, ?array $context = null): array
    {
        if ($this->launchEndpoint === '') {
            throw self::configError('The launch endpoint is not configured', 'config_endpoints');
        }
        if (!preg_match(self::CLIENT_ID_PATTERN, $target)) {
            throw new SsoError('INVALID_REQUEST', 'target is not a valid app id', 'invalid_target');
        }
        if (strpos($email, '@') === false) {
            throw new SsoError('INVALID_REQUEST', 'email is not a valid address', 'invalid_email');
        }
        if ($context !== null && $context !== [] && array_keys($context) === range(0, count($context) - 1)) {
            throw new SsoError('INVALID_REQUEST', 'context must be key => value pairs, not a list', 'invalid_context');
        }
        $body = $this->post($this->launchEndpoint, function () use ($target, $email, $context) {
            return [
                'client_assertion' => $this->buildClientAssertion(),
                'target' => $target,
                'email' => trim($email),
                'context' => $context === null ? null : (object) $context,
            ];
        });
        $url = isset($body['launch_url']) ? $body['launch_url'] : null;
        if (!is_string($url) || !preg_match('#^https?://#', $url)) {
            throw new SsoError('SSO_UNAVAILABLE', 'The orchestrator returned no launch URL', 'bad_response');
        }
        return ['launch_url' => $url, 'expires_in' => isset($body['expires_in']) ? (int) $body['expires_in'] : 0];
    }

    /** @throws SsoError */
    public function launchUrl(string $target, string $email, ?array $context = null): string
    {
        return $this->createLaunch($target, $email, $context)['launch_url'];
    }

    // ------------------------------------------------------------------
    // Endpoints: [status, body] for frameworks, serve*() for plain PHP
    // ------------------------------------------------------------------

    /**
     * Sign a person in from the landing page's request body ({"code": ...})
     * or the code itself. $onLogin(array $identity) returns your login's
     * answer (an array, sent as JSON); throw SsoRefused to refuse.
     * @param mixed $bodyOrCode
     * @return array [int status, array body]
     */
    public function signIn($bodyOrCode, callable $onLogin): array
    {
        $code = is_array($bodyOrCode) ? (isset($bodyOrCode['code']) ? $bodyOrCode['code'] : null) : $bodyOrCode;
        try {
            $identity = $this->redeem($code);
        } catch (SsoError $e) {
            return self::failure($e, 'sign-in');
        }
        try {
            $result = $onLogin($identity);
        } catch (SsoRefused $e) {
            error_log(sprintf('sso-client: sign-in refused by the app for %s: %s (%s)', $identity['email'], $e->getMessage(), $e->reason));
            return [$e->status, array_merge(['reason' => $e->reason, 'message' => $e->getMessage(), 'email' => $identity['email']], $e->extra)];
        } catch (Throwable $e) {
            error_log(sprintf('sso-client: your sign-in code failed for %s: %s: %s', $identity['email'], get_class($e), $e->getMessage()));
            $described = self::describeReason('SERVER_ERROR');
            return [$described[0], ['reason' => 'SERVER_ERROR', 'message' => $described[1], 'email' => $identity['email']]];
        }
        error_log(sprintf('sso-client: signed in %s via %s', $identity['email'], $identity['source']));
        return [200, $result === null ? ['ok' => true] : $result];
    }

    /** @return array [int status, array body] with body {launch_url, expires_in} on success */
    public function launch($target, ?string $email, $context = null): array
    {
        if ($email === null || $email === '') {
            return [403, ['reason' => 'SIGN_IN_REFUSED', 'message' => 'Sign in first.']];
        }
        try {
            if (!is_string($target)) {
                throw new SsoError('INVALID_REQUEST', 'target is missing', 'invalid_target');
            }
            if ($context !== null && !is_array($context)) {
                throw new SsoError('INVALID_REQUEST', 'context must be a JSON object', 'invalid_context');
            }
            return [200, $this->createLaunch($target, $email, $context)];
        } catch (SsoError $e) {
            return self::failure($e, 'launch to ' . (is_string($target) ? $target : '?'));
        }
    }

    /**
     * A whole POST endpoint for the landing page: reads {"code"}, answers JSON.
     * $client defaults to SsoClient::fromEnv().
     */
    public static function serveRedeem(callable $onLogin, ?self $client = null): void
    {
        if (!self::requirePost()) {
            return;
        }
        $client = $client ?: self::clientOrRespond();
        if ($client === null) {
            return;
        }
        $answer = $client->signIn(self::requestBody(), $onLogin);
        self::respond($answer[0], $answer[1]);
    }

    /**
     * A whole POST endpoint for opening another app: reads {"target", "context"?},
     * answers {"launch_url", "expires_in"}. $currentUserEmail() returns the
     * signed-in person's email, or null.
     */
    public static function serveLaunch(callable $currentUserEmail, ?self $client = null): void
    {
        if (!self::requirePost()) {
            return;
        }
        $email = $currentUserEmail();
        $client = $client ?: self::clientOrRespond();
        if ($client === null) {
            return;
        }
        $body = self::requestBody();
        $answer = $client->launch(
            isset($body['target']) ? $body['target'] : null,
            is_string($email) ? $email : null,
            isset($body['context']) ? $body['context'] : null
        );
        self::respond($answer[0], $answer[1]);
    }

    // ------------------------------------------------------------------
    // The client assertion: proves a request comes from this app
    // ------------------------------------------------------------------

    public function buildClientAssertion(): string
    {
        $now = time();
        $header = ['alg' => 'RS256', 'typ' => 'JWT'];
        $payload = [
            'iss' => $this->clientId,
            'sub' => $this->clientId,
            'aud' => $this->audience,
            'iat' => $now,
            'exp' => $now + self::ASSERTION_TTL_SECONDS,
            'jti' => self::uuid4(),
        ];
        $signing = self::b64url(json_encode($header)) . '.' . self::b64url(json_encode($payload, JSON_UNESCAPED_SLASHES));
        $signature = '';
        if (!openssl_sign($signing, $signature, $this->privateKey, OPENSSL_ALGO_SHA256)) {
            throw self::configError('Could not sign the client assertion', 'config_private_key');
        }
        return $signing . '.' . self::b64url($signature);
    }

    // ------------------------------------------------------------------
    // The orchestrator's public keys
    // ------------------------------------------------------------------

    /**
     * The key to verify a token with $kid. With $refresh, fetch the keys again
     * first (at most every KEY_REFRESH_MIN_SECONDS); null when that isn't
     * possible, so the caller keeps its original error.
     * @return resource|object|null
     */
    private function keyFor(?string $kid, bool $refresh = false)
    {
        if ($this->pinnedKey !== null) {
            return $refresh ? null : $this->pinnedKey;
        }
        if ($this->jwksUri === '') {
            throw self::configError('Set SSO_ORCHESTRATOR_URL so the orchestrator key can be fetched', 'config_public_key');
        }
        if ($this->keys === null) {
            $this->readKeyCache();
        }
        $age = time() - $this->keysAt;
        $unknown = $kid !== null && $this->keys !== null && !isset($this->keys[$kid]);
        if ($this->keys === null || $age >= self::KEY_CACHE_SECONDS
            || (($refresh || $unknown) && $age >= self::KEY_REFRESH_MIN_SECONDS)) {
            try {
                $this->keys = $this->fetchKeys();
                $this->keysAt = time();
                $this->writeKeyCache();
            } catch (SsoError $e) {
                if ($this->keys === null) {
                    throw $e;
                }
                error_log('sso-client: could not refresh the orchestrator keys, using the ones from ' . date('c', $this->keysAt) . ': ' . $e->getMessage());
                if ($refresh) {
                    return null;
                }
            }
        } elseif ($refresh) {
            return null;
        }
        $pem = $kid !== null && isset($this->keys[$kid]) ? $this->keys[$kid] : reset($this->keys);
        $key = openssl_pkey_get_public($pem);
        return $key === false ? null : $key;
    }

    /**
     * GET from the orchestrator as this app. Its config and public keys
     * (/sso/config, /sso/jwks.json) answer registered apps only: the request
     * carries a client assertion, the same proof as launch and redeem.
     * @return array the http() answer
     */
    public function signedGet(string $url): array
    {
        $answer = self::http('GET', $url, null, $this->timeout, ['Authorization: Bearer ' . $this->buildClientAssertion()]);
        if (isset($answer['errno'])) {
            throw new SsoError('SSO_UNAVAILABLE', "Could not reach the orchestrator at $url: {$answer['error']}", 'unreachable');
        }
        if (in_array($answer['status'], [401, 403, 404], true)) {
            // A server that answers registered apps only says 404 to anyone else.
            throw new SsoError('SSO_UNAVAILABLE', "The orchestrator didn't accept this app at $url ({$answer['status']}): "
                . "check SSO_CLIENT_ID and this app's private key, or re-run setup", 'invalid_client');
        }
        return $answer;
    }

    /** @return array<string,string> kid => PEM */
    private function fetchKeys(): array
    {
        $answer = $this->signedGet($this->jwksUri);
        if ($answer['status'] !== 200 || !is_array($answer['json']) || !isset($answer['json']['keys']) || !is_array($answer['json']['keys'])) {
            throw new SsoError('SSO_UNAVAILABLE', "Unexpected answer ({$answer['status']}) from {$this->jwksUri}", 'bad_response');
        }
        $keys = [];
        foreach ($answer['json']['keys'] as $jwk) {
            if (!is_array($jwk) || !isset($jwk['kty'], $jwk['kid'], $jwk['n'], $jwk['e']) || $jwk['kty'] !== 'RSA') {
                continue;
            }
            $pem = self::jwkToPem($jwk['n'], $jwk['e']);
            if ($pem !== null) {
                $keys[(string) $jwk['kid']] = $pem;
            }
        }
        if (!$keys) {
            throw new SsoError('SSO_UNAVAILABLE', 'The orchestrator did not publish a public key', 'config_public_key');
        }
        return $keys;
    }

    private function keyCacheFile(): string
    {
        return rtrim($this->cacheDir, '/\\') . DIRECTORY_SEPARATOR
            . 'sso-client-keys-' . substr(hash('sha256', $this->jwksUri . '|' . $this->clientId), 0, 20) . '.json';
    }

    /** PHP starts fresh on every request, so the keys are kept in a file, signed
        with a secret only this app has: a key planted in the file is ignored. */
    private function readKeyCache(): void
    {
        $raw = @file_get_contents($this->keyCacheFile());
        $data = is_string($raw) ? json_decode($raw, true) : null;
        if (!is_array($data) || !isset($data['at'], $data['keys'], $data['mac']) || !is_array($data['keys']) || !$data['keys']) {
            return;
        }
        $expected = hash_hmac('sha256', json_encode([$data['at'], $data['keys']]), $this->cacheSecret);
        if (!is_string($data['mac']) || !hash_equals($expected, $data['mac']) || $data['at'] > time() + 60) {
            return;
        }
        $this->keys = $data['keys'];
        $this->keysAt = (int) $data['at'];
    }

    private function writeKeyCache(): void
    {
        $file = $this->keyCacheFile();
        $data = ['at' => $this->keysAt, 'keys' => $this->keys];
        $data['mac'] = hash_hmac('sha256', json_encode([$data['at'], $data['keys']]), $this->cacheSecret);
        $temp = @tempnam(dirname($file), 'sso');
        if ($temp === false) {
            return;  // the cache is optional: the keys are fetched again next time
        }
        if (@file_put_contents($temp, json_encode($data)) === false || !@rename($temp, $file)) {
            @unlink($temp);
        }
    }

    // ------------------------------------------------------------------
    // HTTP
    // ------------------------------------------------------------------

    /**
     * POST JSON. A connection that never opened is retried once with a fresh
     * payload (a client assertion is single use); nothing else is retried,
     * because a launch code is single use.
     */
    private function post(string $url, callable $payload): array
    {
        $answer = null;
        for ($attempt = 1; $attempt <= 2; $attempt++) {
            $answer = self::http('POST', $url, $payload(), $this->timeout);
            if (!isset($answer['errno']) || !in_array($answer['errno'], [6, 7], true)) {
                break;  // 6: host not found, 7: couldn't connect
            }
        }
        if (isset($answer['errno'])) {
            throw new SsoError('SSO_UNAVAILABLE', "Could not reach the orchestrator: {$answer['error']}", 'unreachable');
        }
        $status = $answer['status'];
        if ($status >= 500) {
            throw new SsoError('SSO_UNAVAILABLE', "Orchestrator error ($status)", 'orchestrator_error');
        }
        if ($status >= 400) {
            list($code, $message) = self::errorFrom($answer['json'], $status);
            $reason = isset(self::CODE_REASONS[$code]) ? self::CODE_REASONS[$code] : 'SSO_REJECTED';
            throw new SsoError($reason, $message, $code);
        }
        if (!is_array($answer['json'])) {
            throw new SsoError('SSO_UNAVAILABLE', 'The orchestrator returned an unexpected body', 'bad_response');
        }
        return $answer['json'];
    }

    /**
     * One request. ['status', 'json', 'body', 'headers'], or ['errno', 'error']
     * when no answer came.
     */
    public static function http(string $method, string $url, ?array $json, float $timeout = 10.0, array $extraHeaders = []): array
    {
        $headers = array_merge(['Accept: application/json', 'User-Agent: sso-client-php/' . self::VERSION], $extraHeaders);
        $responseHeaders = [];
        $curl = curl_init($url);
        curl_setopt_array($curl, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_TIMEOUT_MS => (int) ($timeout * 1000),
            CURLOPT_CONNECTTIMEOUT_MS => (int) (min($timeout, 5.0) * 1000),
            CURLOPT_HEADERFUNCTION => function ($handle, $line) use (&$responseHeaders) {
                $pair = explode(':', $line, 2);
                if (count($pair) === 2) {
                    $responseHeaders[strtolower(trim($pair[0]))] = trim($pair[1]);
                }
                return strlen($line);
            },
        ]);
        if ($method === 'POST') {
            $headers[] = 'Content-Type: application/json';
            curl_setopt($curl, CURLOPT_POST, true);
            curl_setopt($curl, CURLOPT_POSTFIELDS, json_encode($json, JSON_UNESCAPED_SLASHES));
        }
        curl_setopt($curl, CURLOPT_HTTPHEADER, $headers);
        $body = curl_exec($curl);
        $errno = curl_errno($curl);
        $error = curl_error($curl);
        $status = (int) curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
        if (PHP_VERSION_ID < 80000) {
            curl_close($curl);
        }
        if ($body === false || $errno !== 0) {
            return ['errno' => $errno, 'error' => $error];
        }
        return ['status' => $status, 'json' => json_decode((string) $body, true), 'body' => (string) $body, 'headers' => $responseHeaders];
    }

    /** Orchestrator errors look like {"detail": {"code", "message"}}, {"detail": "..."} or FastAPI's 422 list. */
    private static function errorFrom($body, int $status): array
    {
        $detail = is_array($body) && isset($body['detail']) ? $body['detail'] : null;
        if (is_array($detail) && isset($detail['code'])) {
            return [(string) $detail['code'], isset($detail['message']) ? (string) $detail['message'] : 'Request rejected'];
        }
        if (is_string($detail)) {
            return ["http_$status", $detail];
        }
        if (is_array($detail)) {
            $messages = [];
            foreach ($detail as $item) {
                if (is_array($item) && isset($item['msg'])) {
                    $messages[] = (string) $item['msg'];
                }
            }
            return ['invalid_request', $messages ? implode('; ', $messages) : 'Invalid request'];
        }
        return ["http_$status", 'Request rejected'];
    }

    // ------------------------------------------------------------------
    // Plain-PHP request and response helpers
    // ------------------------------------------------------------------

    private static function requirePost(): bool
    {
        $method = isset($_SERVER['REQUEST_METHOD']) ? strtoupper($_SERVER['REQUEST_METHOD']) : 'GET';
        if ($method === 'POST') {
            return true;
        }
        header('Allow: POST');
        self::respond(405, ['reason' => 'INVALID_REQUEST', 'message' => 'Use POST.']);
        return false;
    }

    private static function clientOrRespond(): ?self
    {
        try {
            return self::fromEnv();
        } catch (SsoError $e) {
            error_log('sso-client: SSO is not set up on this server: ' . $e->getMessage() . ' (run `php SsoClient.php setup`, then `php SsoClient.php check`)');
            self::respond($e->status, $e->toArray());
            return null;
        }
    }

    private static function requestBody(): array
    {
        $raw = (string) file_get_contents('php://input', false, null, 0, 65536);
        $json = json_decode($raw, true);
        if (is_array($json)) {
            return $json;
        }
        return is_array($_POST) ? $_POST : [];
    }

    private static function respond(int $status, $body): void
    {
        if (!headers_sent()) {
            http_response_code($status);
            header('Content-Type: application/json');
            header('Cache-Control: no-store');
        }
        echo json_encode($body, JSON_UNESCAPED_SLASHES);
    }

    private static function failure(SsoError $e, string $what): array
    {
        error_log(sprintf('sso-client: %s failed: %s (%s: %s)%s', $what, $e->reason, $e->cause, $e->getMessage(),
            $e->email ? ' for ' . $e->email : ''));
        return [$e->status, $e->toArray()];
    }

    // ------------------------------------------------------------------
    // Small helpers
    // ------------------------------------------------------------------

    private static function configError(string $detail, string $cause): SsoError
    {
        return new SsoError('SSO_UNAVAILABLE', $detail, $cause);
    }

    private static function rejected(string $detail): SsoError
    {
        return new SsoError('SSO_REJECTED', $detail, 'invalid_identity_token');
    }

    /** https, except on this machine (localhost) or when http is allowed for a private network. */
    public static function checkUrl(string $name, string $url, bool $allowHttp): void
    {
        $parts = parse_url($url);
        $scheme = is_array($parts) && isset($parts['scheme']) ? strtolower($parts['scheme']) : '';
        $host = is_array($parts) && isset($parts['host']) ? strtolower($parts['host']) : '';
        if ($host === '' || ($scheme !== 'https' && $scheme !== 'http')) {
            throw self::configError("$name is not a valid URL ($url)", 'config_url');
        }
        if ($scheme === 'http' && !in_array($host, self::LOCAL_HOSTS, true) && !$allowHttp) {
            throw self::configError("$name must use https ($url). http is only allowed for localhost, "
                . 'or on a private network with SSO_ALLOW_HTTP=true', 'config_url');
        }
    }

    private static function loadPrivateKey(string $pem)
    {
        if ($pem === '') {
            throw self::configError('No private key: set SSO_CLIENT_PRIVATE_KEY_PATH or SSO_CLIENT_PRIVATE_KEY (setup writes one)', 'config_private_key');
        }
        $key = openssl_pkey_get_private($pem);
        $details = $key === false ? false : openssl_pkey_get_details($key);
        if ($details === false || $details['type'] !== OPENSSL_KEYTYPE_RSA || $details['bits'] < self::MIN_RSA_KEY_BITS) {
            throw self::configError('The private key must be an unencrypted RSA key of at least ' . self::MIN_RSA_KEY_BITS . ' bits', 'config_private_key');
        }
        return $key;
    }

    private static function verifySignature(string $data, string $signature, $key): bool
    {
        return $key !== null && $signature !== '' && openssl_verify($data, $signature, $key, OPENSSL_ALGO_SHA256) === 1;
    }

    /** An RSA public key (JWK n and e) as PEM. */
    private static function jwkToPem($n, $e): ?string
    {
        if (!is_string($n) || !is_string($e)) {
            return null;
        }
        $modulus = self::b64urlDecode($n);
        $exponent = self::b64urlDecode($e);
        if ($modulus === '' || $exponent === '') {
            return null;
        }
        $rsaKey = self::der(0x30, self::der(0x02, self::unsigned($modulus)) . self::der(0x02, self::unsigned($exponent)));
        $algorithm = self::der(0x30, "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00");  // rsaEncryption, NULL
        $spki = self::der(0x30, $algorithm . self::der(0x03, "\x00" . $rsaKey));
        $pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($spki), 64, "\n") . "-----END PUBLIC KEY-----\n";
        return openssl_pkey_get_public($pem) === false ? null : $pem;
    }

    private static function unsigned(string $bytes): string
    {
        $bytes = ltrim($bytes, "\x00");
        return ($bytes === '' || ord($bytes[0]) > 0x7f) ? "\x00" . $bytes : $bytes;
    }

    private static function der(int $tag, string $content): string
    {
        $length = strlen($content);
        if ($length < 0x80) {
            return chr($tag) . chr($length) . $content;
        }
        $lengthBytes = ltrim(pack('N', $length), "\x00");
        return chr($tag) . chr(0x80 | strlen($lengthBytes)) . $lengthBytes . $content;
    }

    public static function b64url(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    public static function b64urlDecode(string $data): string
    {
        $decoded = base64_decode(strtr($data, '-_', '+/') . str_repeat('=', (4 - strlen($data) % 4) % 4), true);
        return $decoded === false ? '' : $decoded;
    }

    private static function uuid4(): string
    {
        $bytes = random_bytes(16);
        $bytes[6] = chr((ord($bytes[6]) & 0x0f) | 0x40);
        $bytes[8] = chr((ord($bytes[8]) & 0x3f) | 0x80);
        return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($bytes), 4));
    }

    private static function flag($value): bool
    {
        return in_array(strtolower(trim((string) $value)), ['1', 'true', 'yes', 'on'], true);
    }

    /** A PEM as it may arrive from a host's settings: one line with literal \n, in quotes, with Windows line ends. */
    private static function pemText(string $value): string
    {
        $text = trim($value);
        if (strlen($text) >= 2 && $text[0] === substr($text, -1) && ($text[0] === '"' || $text[0] === "'")) {
            $text = substr($text, 1, -1);
        }
        return trim(str_replace(["\\n", "\r\n"], ["\n", "\n"], $text));
    }

    private static function readFile(string $path, string $what): string
    {
        $text = is_file($path) ? @file_get_contents($path) : false;
        if ($text === false) {
            throw self::configError("Could not read the $what file $path", 'config_key_file');
        }
        return $text;
    }

    private static function realEnv(string $name): ?string
    {
        $value = getenv($name);
        if (is_string($value) && $value !== '') {
            return $value;
        }
        foreach ([$_SERVER, $_ENV] as $source) {
            if (isset($source[$name]) && is_string($source[$name]) && $source[$name] !== '') {
                return $source[$name];
            }
        }
        return null;
    }

    private static function isAbsolutePath(string $path): bool
    {
        return $path !== '' && ($path[0] === '/' || $path[0] === '\\' || preg_match('#^[A-Za-z]:[/\\\\]#', $path) === 1);
    }

    private static function findEnvFile(?string $envFile): ?string
    {
        if ($envFile !== null) {
            return is_file($envFile) ? $envFile : null;
        }
        $candidates = [self::realEnv('SSO_ENV_FILE'), getcwd() . DIRECTORY_SEPARATOR . '.env', __DIR__ . DIRECTORY_SEPARATOR . '.env'];
        foreach ($candidates as $candidate) {
            if ($candidate !== null && is_file($candidate)) {
                return $candidate;
            }
        }
        return null;
    }

    /** The SSO_* lines of a .env file, without quotes and trailing " # comments". */
    public static function envFileValues(string $path): array
    {
        $values = [];
        $text = @file_get_contents($path);
        if ($text === false) {
            return $values;
        }
        foreach (preg_split('/\r\n|\r|\n/', $text) as $line) {
            $line = trim($line);
            if (strpos($line, 'export ') === 0) {
                $line = ltrim(substr($line, 7));
            }
            if (strpos($line, 'SSO_') !== 0 || strpos($line, '=') === false) {
                continue;
            }
            list($key, $value) = array_map('trim', explode('=', $line, 2));
            if ($value !== '' && ($value[0] === '"' || $value[0] === "'")) {
                $end = strpos($value, $value[0], 1);
                if ($end !== false) {
                    $value = substr($value, 1, $end - 1);
                }
            } else {
                $value = rtrim(preg_split('/\s#/', $value, 2)[0]);
            }
            if (!array_key_exists($key, $values)) {
                $values[$key] = $value;
            }
        }
        return $values;
    }

    // ------------------------------------------------------------------
    // Command line: setup and check
    // ------------------------------------------------------------------

    public static function main(array $argv): int
    {
        $command = isset($argv[1]) ? $argv[1] : '';
        $options = self::parseOptions(array_slice($argv, 2));
        try {
            if ($command === 'setup') {
                return self::setup($options);
            }
            if ($command === 'check') {
                return self::check($options);
            }
        } catch (SsoError $e) {
            fwrite(STDERR, 'error: ' . $e->getMessage() . "\n");
            return 2;
        }
        fwrite(STDERR, "sso-client for PHP " . self::VERSION . "\n\n"
            . "  php SsoClient.php setup --code <setup code> --app-url <frontend URL> --orchestrator <SSO URL>\n"
            . "        [--landing-path /sso] [--env-file .env] [--keys-dir ./keys] [--rotate-key] [--allow-http]\n"
            . "  php SsoClient.php check [--env-file .env]\n\n"
            . "Get the setup code from the app's Setup panel in the SSO portal.\n");
        return $command === '' || $command === 'help' || $command === '--help' ? 0 : 2;
    }

    private static function parseOptions(array $args): array
    {
        $options = [];
        for ($i = 0; $i < count($args); $i++) {
            $arg = $args[$i];
            if (strpos($arg, '--') !== 0) {
                continue;
            }
            $name = substr($arg, 2);
            if (strpos($name, '=') !== false) {
                list($name, $value) = explode('=', $name, 2);
                $options[$name] = $value;
            } elseif (in_array($name, ['rotate-key', 'allow-http'], true)) {
                $options[$name] = true;
            } elseif ($i + 1 < count($args)) {
                $options[$name] = $args[++$i];
            }
        }
        return $options;
    }

    private static function fail(string $message): int
    {
        fwrite(STDERR, "error: $message\n");
        return 2;
    }

    private static function setup(array $o): int
    {
        $allowHttp = !empty($o['allow-http']);
        $base = rtrim((string) (isset($o['orchestrator']) ? $o['orchestrator'] : self::realEnv('SSO_ORCHESTRATOR_URL')), '/');
        if ($base === '') {
            return self::fail('give --orchestrator, e.g. https://sso.example.com/auth_orchestrator');
        }
        try {
            self::checkUrl('--orchestrator', $base, $allowHttp);
        } catch (SsoError $e) {
            return self::fail($e->getMessage() . '; add --allow-http only for a private network');
        }
        $code = trim((string) (isset($o['code']) ? $o['code'] : self::realEnv('SSO_SETUP_CODE')));
        $pieces = explode(':', $code, 2);
        if (count($pieces) !== 2 || !preg_match(self::CLIENT_ID_PATTERN, $pieces[0]) || strlen($pieces[1]) < 30) {
            return self::fail("give --code: the setup code from the app's Setup panel in the SSO portal (<app id>:<secret>)");
        }
        $clientId = $pieces[0];
        if (empty($o['app-url'])) {
            return self::fail('give --app-url: your frontend URL, e.g. https://my-app.com');
        }
        $landingUrl = rtrim($o['app-url'], '/') . '/' . ltrim(isset($o['landing-path']) ? $o['landing-path'] : '/sso', '/');
        $envFile = isset($o['env-file']) ? $o['env-file'] : '.env';
        $keysDir = rtrim(isset($o['keys-dir']) ? $o['keys-dir'] : './keys', '/\\');
        echo "Setting up $clientId on $base\n";

        // 1. the key pair; only the public half is sent
        $privatePath = $keysDir . DIRECTORY_SEPARATOR . $clientId . '_private.pem';
        $created = !empty($o['rotate-key']) || !is_file($privatePath);
        if ($created) {
            list($privatePem, $publicPem) = self::newKeyPair();
            if (!is_dir($keysDir) && !@mkdir($keysDir, 0700, true)) {
                return self::fail("could not create $keysDir");
            }
            // Saved before registering, so a failure below can't lose the key.
            if (@file_put_contents($privatePath, $privatePem) === false) {
                return self::fail("could not write $privatePath");
            }
            @chmod($privatePath, 0600);
            @file_put_contents($keysDir . DIRECTORY_SEPARATOR . $clientId . '_public.pem', $publicPem);
        } else {
            $key = openssl_pkey_get_private((string) file_get_contents($privatePath));
            if ($key === false) {
                return self::fail("$privatePath is not a valid private key: delete it, or add --rotate-key");
            }
            $publicPem = openssl_pkey_get_details($key)['key'];
        }

        // 2. register the public key and the landing URL, spending the code. The
        //    answer carries the SSO's config (the code is the proof: no key yet).
        $answer = self::http('POST', "$base/sso/setup", [
            'setup_code' => $code, 'public_key_pem' => $publicPem, 'landing_url' => $landingUrl,
        ]);
        if (isset($answer['errno'])) {
            return self::fail('could not reach the SSO server: ' . $answer['error']);
        }
        if ($answer['status'] === 404 || $answer['status'] === 405) {
            return self::fail("this SSO server doesn't take setup codes yet: ask your SSO admin to update it");
        }
        if ($answer['status'] !== 200 || !is_array($answer['json'])) {
            $error = self::errorFrom($answer['json'], $answer['status']);
            return self::fail("the setup code was refused ({$answer['status']}): {$error[1]}");
        }
        $saved = $answer['json'];
        echo '  setup code accepted for ' . (isset($saved['project_name']) ? $saved['project_name'] : $clientId) . "\n";
        echo '  ' . ($created ? 'generated' : 'reused') . " $privatePath  (secret: keep it out of git)\n";
        echo '  public key registered, fingerprint ' . (isset($saved['fingerprint']) ? $saved['fingerprint'] : '?') . "\n";
        echo '  landing URL ' . (isset($saved['landing_url']) ? $saved['landing_url'] : $landingUrl) . "\n";

        // 3. the SSO's config (audience, issuer): in the setup answer, or read as
        //    this app now that its key is registered (an older SSO server).
        $config = isset($saved['config']) && is_array($saved['config']) ? $saved['config'] : null;
        if ($config === null) {
            try {
                $client = new self(['client_id' => $clientId, 'private_key_path' => $privatePath,
                    'orchestrator_url' => $base, 'allow_http' => $allowHttp]);
                $config = $client->signedGet("$base/sso/config")['json'];
            } catch (SsoError $e) {
                return self::fail("the key is registered, but the SSO's config couldn't be read: " . $e->getMessage());
            }
            if (!is_array($config)) {
                return self::fail("the key is registered, but the SSO's config couldn't be read");
            }
        }

        // 4. .env
        $lines = [
            '# --- SSO (written by `php SsoClient.php setup`; re-run it to refresh, `php SsoClient.php check` to test) ---',
            "SSO_CLIENT_ID=$clientId",
            'SSO_CLIENT_PRIVATE_KEY_PATH=' . self::pathForEnv($privatePath, $envFile),
            "SSO_ORCHESTRATOR_URL=$base",
        ];
        if (isset($config['audience']) && $config['audience'] !== 'orchestrator') {
            $lines[] = 'SSO_AUDIENCE=' . $config['audience'];
        }
        if (isset($config['identity_token_issuer']) && $config['identity_token_issuer'] !== 'orchestrator') {
            $lines[] = 'SSO_ORCHESTRATOR_ISSUER=' . $config['identity_token_issuer'];
        }
        if ($allowHttp) {
            $lines[] = '# http to the orchestrator: private network only, never over the internet';
            $lines[] = 'SSO_ALLOW_HTTP=true';
        }
        echo '  ' . self::writeEnvBlock($envFile, implode("\n", $lines)) . " $envFile\n";

        echo "\nDone. Next:\n";
        echo "  backend:  a POST endpoint that calls SsoClient::serveRedeem(function (\$identity) { ... })\n";
        echo "  frontend: a page at $landingUrl that POSTs the #code to it (sso-landing.js does this)\n";
        echo "  then:     php SsoClient.php check\n";
        return 0;
    }

    private static function check(array $o): int
    {
        $envFile = isset($o['env-file']) ? $o['env-file'] : '.env';
        echo "Checking SSO for this app\n";
        $report = function ($ok, $text, $hint = '') {
            echo '  ' . ($ok ? 'ok  ' : 'FAIL') . "  $text\n";
            if (!$ok && $hint !== '') {
                echo "        -> $hint\n";
            }
            return $ok;
        };
        try {
            $client = self::fromEnv(is_file($envFile) ? $envFile : null);
        } catch (SsoError $e) {
            $report(false, 'settings: ' . $e->getMessage(), 'run `php SsoClient.php setup`, or set the SSO_* variables');
            return 1;
        }
        $report(true, "settings: app {$client->clientId}, private key loaded");

        if ($client->orchestratorUrl !== '') {
            // Read as this app: the SSO shows its config to registered apps only.
            try {
                $answer = $client->signedGet($client->orchestratorUrl . '/sso/config');
            } catch (SsoError $e) {
                if ($e->cause === 'invalid_client') {
                    $report(false, "app key: the orchestrator doesn't accept this app (invalid_client)",
                        'check SSO_CLIENT_ID and the private key, or get a new setup code and re-run setup');
                } else {
                    $report(false, "orchestrator: can't read {$client->orchestratorUrl}/sso/config: " . $e->getMessage(),
                        'check SSO_ORCHESTRATOR_URL, and that this server can reach it');
                }
                return 1;
            }
            if ($answer['status'] !== 200) {
                $report(false, "orchestrator: can't read {$client->orchestratorUrl}/sso/config", 'check SSO_ORCHESTRATOR_URL, and that this server can reach it');
                return 1;
            }
            $report(true, "orchestrator: reachable at {$client->orchestratorUrl}");
            $date = isset($answer['headers']['date']) ? strtotime($answer['headers']['date']) : false;
            if ($date !== false) {
                $skew = time() - $date;
                if (!$report(abs($skew) <= self::CLOCK_LEEWAY_SECONDS, sprintf('clock: this server is %+ds from the orchestrator', $skew),
                    'sync this server\'s clock (NTP); more than ' . self::CLOCK_LEEWAY_SECONDS . 's makes sign-ins fail')) {
                    return 1;
                }
            }
        }
        try {
            $client->keyFor(null);
        } catch (SsoError $e) {
            $report(false, 'orchestrator key: ' . $e->getMessage(), 'check SSO_ORCHESTRATOR_URL');
            return 1;
        }
        $report(true, $client->pinnedKey !== null ? 'orchestrator key: pinned copy' : 'orchestrator key: fetched over https, refreshed when it changes');

        // The orchestrator must refuse a made-up code as a code, not because of who asks.
        try {
            $client->redeem('sso-client-check-' . self::b64url(random_bytes(18)));
            $report(false, 'app key: the orchestrator accepted a made-up code', 'report this to the SSO team');
            return 1;
        } catch (SsoError $e) {
            if ($e->reason !== 'INVALID_CODE') {
                $report(false, "app key: {$e->getMessage()} ({$e->cause})", $e->cause === 'invalid_client'
                    ? "the orchestrator doesn't know this key: get a new setup code and re-run setup"
                    : 'see the message; setup fixes most of these');
                return 1;
            }
        }
        $report(true, 'app key: registered, and accepted by the orchestrator');
        echo "\nAll good. Open the app from the SSO portal to finish: you should land signed in.\n";
        return 0;
    }

    /** [private PEM, public PEM]. On Windows, PHP's openssl needs its openssl.cnf to make keys. */
    public static function newKeyPair(): array
    {
        $options = ['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => self::NEW_KEY_BITS];
        $configs = [null, self::realEnv('OPENSSL_CONF'),
            dirname(PHP_BINARY) . '/extras/ssl/openssl.cnf', dirname(PHP_BINARY) . '/extras/openssl/openssl.cnf'];
        foreach ($configs as $config) {
            if ($config !== null && !is_file($config)) {
                continue;
            }
            $try = $config === null ? $options : $options + ['config' => $config];
            $key = @openssl_pkey_new($try);
            $private = '';
            if ($key !== false && @openssl_pkey_export($key, $private, null, $try)) {
                return [$private, openssl_pkey_get_details($key)['key']];
            }
        }
        while (openssl_error_string() !== false) {
            // clear the queue
        }
        throw new SsoError('SSO_UNAVAILABLE', "PHP's openssl could not make a key pair: set OPENSSL_CONF to your openssl.cnf", 'keygen');
    }

    /** $path as the .env should hold it: relative to the .env's folder. */
    private static function pathForEnv(string $path, string $envFile): string
    {
        $envDir = realpath(dirname($envFile) === '' ? '.' : dirname($envFile));
        $full = realpath($path);
        if ($envDir === false || $full === false) {
            return $path;
        }
        $envDir = rtrim(str_replace('\\', '/', $envDir), '/') . '/';
        $full = str_replace('\\', '/', $full);
        return strpos($full, $envDir) === 0 ? './' . substr($full, strlen($envDir)) : $full;
    }

    /** Add or refresh the SSO block between its markers; the rest of the file is kept. */
    private static function writeEnvBlock(string $envFile, string $block): string
    {
        $newBlock = self::BEGIN_MARK . "\n" . trim($block) . "\n" . self::END_MARK . "\n";
        if (!is_file($envFile)) {
            $dir = dirname($envFile);
            if ($dir !== '' && !is_dir($dir)) {
                @mkdir($dir, 0700, true);
            }
            file_put_contents($envFile, $newBlock);
            return 'created';
        }
        $existing = (string) file_get_contents($envFile);
        $begin = strpos($existing, self::BEGIN_MARK);
        $end = strpos($existing, self::END_MARK);
        if ($begin !== false && $end !== false && $end > $begin) {
            $head = rtrim(substr($existing, 0, $begin), "\r\n");
            $tail = ltrim(substr($existing, $end + strlen(self::END_MARK)), "\r\n");
            file_put_contents($envFile, ($head !== '' ? $head . "\n\n" : '') . $newBlock . $tail);
            return 'updated the SSO block in';
        }
        file_put_contents($envFile, rtrim($existing, "\r\n") . "\n\n" . $newBlock);
        return 'appended the SSO block to';
    }
}

if (PHP_SAPI === 'cli' && isset($_SERVER['argv'][0]) && realpath($_SERVER['argv'][0]) === realpath(__FILE__)) {
    exit(SsoClient::main($_SERVER['argv']));
}

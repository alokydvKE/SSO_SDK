<?php
/**
 * A stand-in SSO server for the PHP connector's tests, run with PHP's
 * built-in server:  php -S 127.0.0.1:<port> fake_orchestrator.php
 * It keeps its state in the JSON file named by FAKE_SSO_STATE, which the
 * tests also edit (codes to hand out, the signing keys, counters).
 */

function b64url(string $data): string
{
    return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
}

function b64url_decode(string $data): string
{
    return (string) base64_decode(strtr($data, '-_', '+/') . str_repeat('=', (4 - strlen($data) % 4) % 4));
}

function sign_jwt(array $header, array $claims, string $privatePem): string
{
    $signing = b64url(json_encode($header)) . '.' . b64url(json_encode($claims, JSON_UNESCAPED_SLASHES));
    openssl_sign($signing, $signature, openssl_pkey_get_private($privatePem), OPENSSL_ALGO_SHA256);
    return $signing . '.' . b64url($signature);
}

function answer(int $status, $body): void
{
    http_response_code($status);
    header('Content-Type: application/json');
    echo json_encode($body, JSON_UNESCAPED_SLASHES);
}

function refuse(int $status, string $code, string $message): void
{
    answer($status, ['detail' => ['code' => $code, 'message' => $message]]);
}

/**
 * The app that signed the assertion, or null (after answering 401, or 404 with
 * $asNotFound: the config and keys look like an unknown page to anyone else).
 */
function client_from_assertion(array &$state, $assertion, bool $asNotFound = false): ?string
{
    $no = function (string $message) use ($asNotFound) {
        if ($asNotFound) {
            answer(404, ['detail' => 'Not Found']);
        } else {
            refuse(401, 'invalid_client', $message);
        }
        return null;
    };
    $parts = is_string($assertion) ? explode('.', $assertion) : [];
    if (count($parts) !== 3) {
        return $no('Missing or malformed client assertion');
    }
    $claims = json_decode(b64url_decode($parts[1]), true);
    $app = is_array($claims) && isset($claims['iss']) ? $claims['iss'] : '';
    if (!isset($state['apps'][$app]['public'])) {
        return $no('Unknown client');
    }
    $ok = openssl_verify($parts[0] . '.' . $parts[1], b64url_decode($parts[2]),
        openssl_pkey_get_public($state['apps'][$app]['public']), OPENSSL_ALGO_SHA256) === 1;
    $now = time();
    if (!$ok || $claims['sub'] !== $app || $claims['aud'] !== 'orchestrator' || $claims['exp'] < $now
        || $claims['exp'] - $claims['iat'] > 900 || in_array($claims['jti'], $state['jti'], true)) {
        return $no('Client assertion rejected');
    }
    $state['jti'][] = $claims['jti'];
    return $app;
}

/** The app signing a GET (Authorization: Bearer <assertion>), or null after a 404. */
function signed_app(array &$state): ?string
{
    $header = isset($_SERVER['HTTP_AUTHORIZATION']) ? $_SERVER['HTTP_AUTHORIZATION'] : '';
    if ($header === '' && function_exists('getallheaders')) {
        foreach (getallheaders() as $name => $value) {
            if (strtolower($name) === 'authorization') {
                $header = $value;
            }
        }
    }
    $pieces = explode(' ', $header, 2);
    $assertion = count($pieces) === 2 && strtolower($pieces[0]) === 'bearer' ? trim($pieces[1]) : null;
    return client_from_assertion($state, $assertion, true);
}

function sso_config(string $base, array $state): array
{
    return [
        'redeem_endpoint' => "$base/sso/redeem",
        'launch_endpoint' => "$base/sso/launch",
        'setup_endpoint' => "$base/sso/setup",
        'jwks_uri' => "$base/sso/jwks.json",
        'audience' => 'orchestrator',
        'identity_token_issuer' => 'orchestrator',
        'orchestrator_public_key_pem' => $state['orch_keys'][0]['public'],
    ];
}

$stateFile = getenv('FAKE_SSO_STATE');
$handle = fopen($stateFile, 'c+');
flock($handle, LOCK_EX);
$state = json_decode(stream_get_contents($handle), true);

$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$base = 'http://' . $_SERVER['HTTP_HOST'];
$input = (string) file_get_contents('php://input');
$body = json_decode($input, true);
$state['requests'][] = $_SERVER['REQUEST_METHOD'] . ' ' . $path;

switch ($path) {
    case '/sso/config':
        if (signed_app($state) === null) {
            break;
        }
        answer(200, sso_config($base, $state));
        break;

    case '/sso/jwks.json':
        if (signed_app($state) === null) {
            break;
        }
        $state['jwks_fetches']++;
        $keys = [];
        foreach ($state['orch_keys'] as $key) {
            $rsa = openssl_pkey_get_details(openssl_pkey_get_public($key['public']))['rsa'];
            $keys[] = ['kty' => 'RSA', 'use' => 'sig', 'alg' => 'RS256', 'kid' => $key['kid'],
                'n' => b64url($rsa['n']), 'e' => b64url($rsa['e'])];
        }
        answer(200, ['keys' => $keys]);
        break;

    case '/sso/setup':
        $code = isset($body['setup_code']) ? $body['setup_code'] : '';
        if (!isset($state['setup_codes'][$code]) || $state['setup_codes'][$code]['used']) {
            refuse(400, 'invalid_setup_code', "This setup code isn't valid. Get a new one from the SSO portal.");
            break;
        }
        $app = explode(':', $code, 2)[0];
        $state['setup_codes'][$code]['used'] = true;
        $state['apps'][$app] = ['public' => $body['public_key_pem'], 'landing_url' => $body['landing_url']];
        // The fingerprint is the SHA-256 of the key's DER form, as the server shows it.
        $pem = preg_replace('/-----[A-Z ]+-----|\s+/', '', $body['public_key_pem']);
        answer(200, ['client_id' => $app, 'project_name' => 'MaxDiff Optimizer',
            'fingerprint' => hash('sha256', base64_decode($pem)), 'landing_url' => $body['landing_url'],
            'allowed_sources' => [], 'config' => sso_config($base, $state)]);
        break;

    case '/sso/redeem':
        $app = client_from_assertion($state, isset($body['client_assertion']) ? $body['client_assertion'] : null);
        if ($app === null) {
            break;
        }
        $code = isset($body['code']) ? $body['code'] : '';
        if (!isset($state['codes'][$code]) || !empty($state['codes'][$code]['used'])) {
            refuse(400, 'invalid_or_expired_code', 'The launch code is invalid, expired, or was already used');
            break;
        }
        $grant = $state['codes'][$code];
        $state['codes'][$code]['used'] = true;
        $now = time();
        $claims = [
            'iss' => 'orchestrator',
            'aud' => isset($grant['aud']) ? $grant['aud'] : $app,
            'sub' => $grant['email'],
            'email' => $grant['email'],
            'email_verified' => !empty($grant['email_verified']),
            'src' => $grant['src'],
            'ctx' => isset($grant['ctx']) ? (object) $grant['ctx'] : new stdClass(),
            'iat' => $now,
            'exp' => $now + 120 + (isset($grant['exp_offset']) ? $grant['exp_offset'] : 0),
            'jti' => bin2hex(random_bytes(8)),
        ];
        $signer = $state['orch_keys'][0];
        $private = isset($grant['sign_with']) ? $state[$grant['sign_with']] : $signer['private'];
        answer(200, [
            'identity_token' => sign_jwt(['alg' => 'RS256', 'typ' => 'JWT', 'kid' => $signer['kid']], $claims, $private),
            'email' => $grant['email'], 'source' => $grant['src'], 'context' => $claims['ctx'],
        ]);
        break;

    case '/sso/launch':
        $app = client_from_assertion($state, isset($body['client_assertion']) ? $body['client_assertion'] : null);
        if ($app === null) {
            break;
        }
        // As sent: {} and [] look the same once decoded into an array.
        $sent = json_decode($input);
        $state['last_launch_context'] = json_encode(isset($sent->context) ? $sent->context : null);
        $target = isset($body['target']) ? $body['target'] : '';
        if (!in_array($target, $state['targets'], true)) {
            refuse(404, 'unknown_target', 'Unknown target app');
            break;
        }
        answer(200, ['launch_url' => "http://localhost:5601/sso#code=" . bin2hex(random_bytes(16)), 'expires_in' => 60]);
        break;

    default:
        answer(404, ['detail' => 'Not Found']);
}

ftruncate($handle, 0);
rewind($handle);
fwrite($handle, json_encode($state, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT));
flock($handle, LOCK_UN);
fclose($handle);

<?php
/**
 * Tests for the PHP connector, with no test framework:
 *
 *     php connectors/php/tests/run_tests.php
 *
 * Starts a stand-in SSO server and a tiny app with PHP's built-in server,
 * runs the setup command against them, then signs in, opens another app,
 * and tries the ways a sign-in must fail. Exits 1 if any check fails.
 */
error_reporting(E_ALL);
set_error_handler(function ($level, $message, $file, $line) {
    if (!(error_reporting() & $level)) {
        return false;  // silenced with @
    }
    throw new ErrorException($message, 0, $level, $file, $line);
});

require __DIR__ . '/../SsoClient.php';
const SSO_FILE = __DIR__ . '/../SsoClient.php';

$passed = 0;
$failed = 0;

function check(bool $ok, string $what, string $detail = ''): void
{
    global $passed, $failed;
    if ($ok) {
        $passed++;
        echo "  ok    $what\n";
    } else {
        $failed++;
        echo "  FAIL  $what" . ($detail !== '' ? "\n          " . trim($detail) : '') . "\n";
    }
}

function expect_error(callable $run, string $reason, string $what): ?SsoError
{
    try {
        $run();
    } catch (SsoError $e) {
        check($e->reason === $reason, $what, "got {$e->reason}: {$e->getMessage()}");
        return $e;
    }
    check(false, $what, 'no error');
    return null;
}

function edit_state(callable $change)
{
    global $stateFile;
    $handle = fopen($stateFile, 'c+');
    flock($handle, LOCK_EX);
    $state = json_decode(stream_get_contents($handle), true);
    $change($state);
    ftruncate($handle, 0);
    rewind($handle);
    fwrite($handle, json_encode($state, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT));
    flock($handle, LOCK_UN);
    fclose($handle);
}

function state(): array
{
    global $stateFile;
    return json_decode(file_get_contents($stateFile), true);
}

/** A launch code the stand-in server will redeem once. */
function grant(array $grant): string
{
    $code = SsoClient::b64url(random_bytes(24));
    edit_state(function (array &$state) use ($code, $grant) {
        $state['codes'][$code] = $grant + ['src' => 'sso_portal', 'email_verified' => true];
    });
    return $code;
}

function start_server(string $router, array $env, string $folder): array
{
    $log = $folder . DIRECTORY_SEPARATOR . basename($router) . '.log';
    for ($try = 0; $try < 5; $try++) {
        $port = random_int(20000, 45000);
        $command = escapeshellarg(PHP_BINARY) . " -S 127.0.0.1:$port " . escapeshellarg($router);
        $process = proc_open(DIRECTORY_SEPARATOR === '\\' ? $command : "exec $command",
            [0 => ['pipe', 'r'], 1 => ['file', $log, 'a'], 2 => ['file', $log, 'a']],
            $pipes, $folder, array_merge(getenv(), $env), ['bypass_shell' => true]);
        for ($i = 0; $i < 50; $i++) {
            usleep(100000);
            if (!isset(SsoClient::http('GET', "http://127.0.0.1:$port/ping", null, 2.0)['errno'])) {
                return [$process, "http://127.0.0.1:$port"];
            }
            if (!proc_get_status($process)['running']) {
                break;
            }
        }
        proc_terminate($process);
    }
    throw new RuntimeException("could not start $router; see $log");
}

function run_cli(array $args, string $folder): array
{
    $command = escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(SSO_FILE) . ' ' . implode(' ', array_map('escapeshellarg', $args));
    $process = proc_open($command, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $folder, getenv(), ['bypass_shell' => true]);
    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);
    return [proc_close($process), $out, $err];
}

function remove_tree(string $path): void
{
    if (is_dir($path) && !is_link($path)) {
        foreach (scandir($path) as $name) {
            if ($name !== '.' && $name !== '..') {
                remove_tree($path . DIRECTORY_SEPARATOR . $name);
            }
        }
        @rmdir($path);
    } else {
        @unlink($path);
    }
}

// ---------------------------------------------------------------------------

echo 'PHP connector tests (PHP ' . PHP_VERSION . ")\n";
$tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'sso-php-' . bin2hex(random_bytes(4));
foreach (['app', 'other', 'cache'] as $folder) {
    mkdir("$tmp/$folder", 0700, true);
}
$stateFile = "$tmp/state.json";
list($orchPrivate, $orchPublic) = SsoClient::newKeyPair();
list($attackerPrivate, $attackerPublic) = SsoClient::newKeyPair();
$setupCode = 'maxdiff:' . str_repeat('s', 43);
$otherCode = 'quiz:' . str_repeat('t', 43);
file_put_contents($stateFile, json_encode([
    'orch_keys' => [['kid' => 'k1', 'private' => $orchPrivate, 'public' => $orchPublic]],
    'attacker' => $attackerPrivate,
    'apps' => [],
    'setup_codes' => [$setupCode => ['used' => false], $otherCode => ['used' => false]],
    'codes' => [],
    'targets' => ['persona_ai'],
    'jwks_fetches' => 0,
    'jti' => [],
    'requests' => [],
]));

$servers = [];
try {
    list($servers[], $orch) = start_server(__DIR__ . '/fake_orchestrator.php', ['FAKE_SSO_STATE' => $stateFile], $tmp);

    echo "\nsetup\n";
    list($exit, $out, $err) = run_cli(['setup', '--code', $setupCode, '--app-url', 'http://localhost:5600/', '--orchestrator', $orch], "$tmp/app");
    check($exit === 0, 'setup with a setup code', $out . $err);
    $env = (string) @file_get_contents("$tmp/app/.env");
    check(strpos($env, "SSO_CLIENT_ID=maxdiff\n") !== false
        && strpos($env, "SSO_CLIENT_PRIVATE_KEY_PATH=./keys/maxdiff_private.pem\n") !== false
        && strpos($env, "SSO_ORCHESTRATOR_URL=$orch\n") !== false, '.env gets the three SSO lines', $env);
    check(is_file("$tmp/app/keys/maxdiff_private.pem"), 'the private key stays in keys/');
    $app = state()['apps']['maxdiff'];
    check($app['landing_url'] === 'http://localhost:5600/sso', 'the landing URL is <app-url>/sso');
    check(strpos($app['public'], 'PUBLIC KEY') !== false && strpos($app['public'], 'PRIVATE') === false, 'only the public key is sent');
    check(state()['requests'] === ['POST /sso/setup'], 'setup sends one request: the code (the config comes back with it)',
        json_encode(state()['requests']));
    foreach (['/sso/config', '/sso/jwks.json'] as $path) {
        $r = SsoClient::http('GET', $orch . $path, null);
        check($r['status'] === 404, "$path without the app's signature looks like an unknown page");
        $r = SsoClient::http('GET', $orch . $path, null, 10.0, ['Authorization: Bearer not.a.token']);
        check($r['status'] === 404, "$path with a made-up signature too");
    }
    list($exit, , $err) = run_cli(['setup', '--code', $setupCode, '--app-url', 'http://localhost:5600', '--orchestrator', $orch], "$tmp/app");
    check($exit === 2 && strpos($err, 'setup code was refused (400)') !== false, 'a used setup code is refused', $err);
    list($exit, , $err) = run_cli(['setup', '--code', 'maxdiff:short', '--app-url', 'http://x.test', '--orchestrator', $orch], "$tmp/app");
    check($exit === 2 && strpos($err, 'give --code') !== false, 'a mistyped setup code is refused before any request', $err);
    list($exit, , $err) = run_cli(['setup', '--code', $otherCode, '--app-url', 'https://x.test', '--orchestrator', 'http://sso.example.com'], "$tmp/other");
    check($exit === 2 && strpos($err, 'must use https') !== false, 'setup refuses http to a non-local SSO server', $err);

    file_put_contents("$tmp/other/.env", "APP_DEBUG=1\n\n# >>> sso-client init >>>\nSSO_CLIENT_ID=old\n# <<< sso-client init <<<\nDB_HOST=db  # comment\n");
    list($exit, $out, $err) = run_cli(['setup', '--code', $otherCode, '--app-url', 'https://quiz.test', '--orchestrator', $orch, '--landing-path', '#/sso'], "$tmp/other");
    $env = (string) file_get_contents("$tmp/other/.env");
    check($exit === 0 && strpos($env, "APP_DEBUG=1\n") === 0 && strpos($env, "DB_HOST=db  # comment\n") !== false
        && strpos($env, 'SSO_CLIENT_ID=old') === false && strpos($env, 'SSO_CLIENT_ID=quiz') !== false,
        "re-running setup replaces only the SSO block", $out . $err . $env);
    check(state()['apps']['quiz']['landing_url'] === 'https://quiz.test/#/sso', 'a hash-routed landing path');

    echo "\ncheck\n";
    list($exit, $out, $err) = run_cli(['check'], "$tmp/app");
    check($exit === 0 && strpos($out, 'All good') !== false, 'check: all good', $out . $err);

    echo "\nsign-in\n";
    chdir("$tmp/other");
    $client = SsoClient::fromEnv("$tmp/app/.env", ['cache_dir' => "$tmp/cache"]);
    check($client->clientId() === 'maxdiff', 'fromEnv reads a .env in another folder (key path relative to it)');
    $code = grant(['email' => 'Ana@Example.com', 'ctx' => ['project' => 12]]);
    $identity = $client->redeem($code);
    check($identity['email'] === 'ana@example.com' && $identity['source'] === 'sso_portal'
        && $identity['context'] === ['project' => 12] && $identity['email_verified'] === true,
        'redeem gives the verified identity', json_encode($identity));
    expect_error(function () use ($client, $code) { $client->redeem($code); }, 'INVALID_CODE', 'a used code is refused');
    $requests = count(state()['requests']);
    expect_error(function () use ($client) { $client->redeem('not a code!'); }, 'INVALID_CODE', 'a malformed code is refused');
    check(count(state()['requests']) === $requests, '... without asking the SSO server');
    expect_error(function () use ($client) { $client->redeem(grant(['email' => 'a@example.com', 'aud' => 'other_app'])); },
        'SSO_REJECTED', 'a token for another app is refused');
    expect_error(function () use ($client) { $client->redeem(grant(['email' => 'a@example.com', 'exp_offset' => -400])); },
        'SSO_REJECTED', 'an expired token is refused');
    expect_error(function () use ($client) { $client->redeem(grant(['email' => 'a@example.com', 'sign_with' => 'attacker'])); },
        'SSO_REJECTED', 'a token signed with another key is refused');

    $strict = SsoClient::fromEnv("$tmp/app/.env", ['cache_dir' => "$tmp/cache", 'require_verified_email' => true]);
    $error = expect_error(function () use ($strict) { $strict->redeem(grant(['email' => 'new@example.com', 'email_verified' => false])); },
        'EMAIL_NOT_VERIFIED', 'require_verified_email refuses an unconfirmed email');
    check($error !== null && $error->email === 'new@example.com' && $error->status === 403, '... with the email and a 403');

    echo "\nthe SSO server's keys\n";
    $fetches = state()['jwks_fetches'];
    $next = SsoClient::fromEnv("$tmp/app/.env", ['cache_dir' => "$tmp/cache"]);
    $next->redeem(grant(['email' => 'b@example.com']));
    check(state()['jwks_fetches'] === $fetches, 'the next request reuses the cached keys');

    $files = glob("$tmp/cache/sso-client-keys-*.json");
    check(count($files) === 1, 'one key cache file');
    $cached = json_decode(file_get_contents($files[0]), true);
    $cached['keys'] = ['k1' => $attackerPublic];
    file_put_contents($files[0], json_encode($cached));
    $victim = SsoClient::fromEnv("$tmp/app/.env", ['cache_dir' => "$tmp/cache"]);
    expect_error(function () use ($victim) { $victim->redeem(grant(['email' => 'evil@example.com', 'sign_with' => 'attacker'])); },
        'SSO_REJECTED', 'a key planted in the cache file is not trusted');
    check(state()['jwks_fetches'] === $fetches + 1, '... the keys are fetched from the SSO server instead');

    list($newPrivate, $newPublic) = SsoClient::newKeyPair();
    edit_state(function (array &$state) use ($newPrivate, $newPublic) {
        array_unshift($state['orch_keys'], ['kid' => 'k2', 'private' => $newPrivate, 'public' => $newPublic]);
    });
    $loadedAt = new ReflectionProperty(SsoClient::class, 'keysAt');
    $loadedAt->setAccessible(true);
    $loadedAt->setValue($client, time() - 60);
    $identity = $client->redeem(grant(['email' => 'c@example.com']));
    check($identity['email'] === 'c@example.com', 'after an SSO key change, the new key is fetched and used');

    echo "\nopening another app\n";
    $launch = $client->createLaunch('persona_ai', 'ana@example.com', ['project' => 12]);
    check(strpos($launch['launch_url'], 'http://localhost:5601/sso#code=') === 0 && $launch['expires_in'] === 60, 'a one-time link');
    check(state()['last_launch_context'] === '{"project":12}', '... the context is sent as a JSON object');
    $client->createLaunch('persona_ai', 'ana@example.com', []);
    check(state()['last_launch_context'] === '{}', '... an empty context too');
    expect_error(function () use ($client) { $client->createLaunch('nope', 'ana@example.com'); }, 'UNKNOWN_TARGET', 'an unknown app');
    expect_error(function () use ($client) { $client->createLaunch('persona_ai', 'ana@example.com', ['a', 'b']); },
        'INVALID_REQUEST', 'a list as context is refused');

    echo "\nframework helpers\n";
    list($status, $body) = $client->signIn(['code' => grant(['email' => 'd@example.com'])], function ($identity) {
        return ['token' => 't-' . $identity['email']];
    });
    check($status === 200 && $body === ['token' => 't-d@example.com'], 'signIn returns your login answer');
    list($status, $body) = $client->signIn(['code' => grant(['email' => 'e@example.com'])], function () {
        throw SsoRefused::noAccount();
    });
    check($status === 404 && $body['reason'] === 'NO_ACCOUNT' && $body['email'] === 'e@example.com', 'noAccount() -> 404 NO_ACCOUNT');
    list($status, $body) = $client->signIn('short', function () { return []; });
    check($status === 400 && $body['reason'] === 'INVALID_CODE', 'a bad code -> 400 INVALID_CODE');
    list($status, $body) = $client->launch('persona_ai', null);
    check($status === 403, 'launch without a signed-in person -> 403');

    echo "\nsettings\n";
    expect_error(function () use ($orchPrivate) {
        new SsoClient(['client_id' => 'maxdiff', 'private_key' => $orchPrivate, 'orchestrator_url' => 'http://sso.example.com']);
    }, 'SSO_UNAVAILABLE', 'http to a non-local SSO server is refused');
    new SsoClient(['client_id' => 'maxdiff', 'private_key' => $orchPrivate, 'orchestrator_url' => 'http://sso.example.com', 'allow_http' => 'true']);
    check(true, '... unless allow_http is set (private networks)');
    new SsoClient(['client_id' => 'maxdiff', 'private_key' => str_replace("\n", '\n', trim($orchPrivate)), 'orchestrator_url' => $orch]);
    check(true, 'a private key on one line with \\n (host secrets) works');
    expect_error(function () use ($orchPublic, $orch) {
        new SsoClient(['client_id' => 'maxdiff', 'private_key' => $orchPublic, 'orchestrator_url' => $orch]);
    }, 'SSO_UNAVAILABLE', 'a public key in place of the private key is refused');
    expect_error(function () use ($orch) {
        new SsoClient(['client_id' => 'bad id', 'private_key' => 'x', 'orchestrator_url' => $orch]);
    }, 'SSO_UNAVAILABLE', 'a bad app id is refused');

    echo "\nendpoints (serveRedeem / serveLaunch)\n";
    list($servers[], $site) = start_server(__DIR__ . '/app_endpoints.php',
        ['SSO_ENV_FILE' => "$tmp/app/.env", 'SSO_CACHE_DIR' => "$tmp/cache"], $tmp);
    $r = SsoClient::http('POST', "$site/api/sso/login", ['code' => grant(['email' => 'f@example.com', 'ctx' => ['tab' => 'results']])]);
    check($r['status'] === 200 && $r['json']['token'] === 'session-for-f@example.com' && $r['json']['context'] === ['tab' => 'results'],
        'serveRedeem signs the person in', $r['body']);
    check(isset($r['headers']['cache-control']) && $r['headers']['cache-control'] === 'no-store', '... and the answer is not cached');
    $r = SsoClient::http('POST', "$site/api/sso/login", ['code' => grant(['email' => 'nobody@example.com'])]);
    check($r['status'] === 404 && $r['json']['reason'] === 'NO_ACCOUNT' && $r['json']['email'] === 'nobody@example.com'
        && $r['json']['message'] !== '', 'no account -> 404 with a message to show', $r['body']);
    $r = SsoClient::http('POST', "$site/api/sso/login", ['code' => grant(['email' => 'trial@example.com'])]);
    check($r['status'] === 402 && $r['json']['reason'] === 'TRIAL_ENDED' && $r['json']['upgrade_url'] === 'https://example.com/upgrade',
        'your own reason, status and fields', $r['body']);
    $r = SsoClient::http('POST', "$site/api/sso/login", ['code' => grant(['email' => 'boom@example.com'])]);
    check($r['status'] === 500 && $r['json']['reason'] === 'SERVER_ERROR' && strpos($r['body'], 'database') === false,
        'an error in your code -> 500, with no details sent', $r['body']);
    $r = SsoClient::http('POST', "$site/api/sso/login", ['code' => 'expired-or-made-up-code-123']);
    check($r['status'] === 400 && $r['json']['reason'] === 'INVALID_CODE', 'a used or made-up code -> 400 INVALID_CODE', $r['body']);
    $r = SsoClient::http('GET', "$site/api/sso/login", null);
    check($r['status'] === 405, 'GET is refused');
    $r = SsoClient::http('POST', "$site/api/sso/open", ['target' => 'persona_ai', 'context' => ['a' => 1]], 10.0, ['X-Test-User: ana@example.com']);
    check($r['status'] === 200 && strpos($r['json']['launch_url'], 'http://localhost:5601/sso#code=') === 0, 'serveLaunch gives a link', $r['body']);
    $r = SsoClient::http('POST', "$site/api/sso/open", ['target' => 'persona_ai'], 10.0);
    check($r['status'] === 403, 'serveLaunch needs a signed-in person');
    $r = SsoClient::http('POST', "$site/api/sso/open", ['target' => 'nope'], 10.0, ['X-Test-User: ana@example.com']);
    check($r['status'] === 404 && $r['json']['reason'] === 'UNKNOWN_TARGET', 'serveLaunch: unknown app -> 404', $r['body']);
} catch (Throwable $e) {
    check(false, 'the tests ran to the end', get_class($e) . ': ' . $e->getMessage() . ' at ' . $e->getFile() . ':' . $e->getLine());
} finally {
    foreach ($servers as $server) {
        proc_terminate($server);
        proc_close($server);
    }
    chdir(__DIR__);
    remove_tree($tmp);
}

echo "\n$passed passed, $failed failed\n";
exit($failed ? 1 : 0);

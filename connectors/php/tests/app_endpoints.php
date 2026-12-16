<?php
/**
 * A tiny PHP app for the tests, run with PHP's built-in server. It finds its
 * settings through SSO_ENV_FILE, as an app with its .env elsewhere would.
 *   POST /api/sso/login  -> SsoClient::serveRedeem
 *   POST /api/sso/open  -> SsoClient::serveLaunch
 */
require __DIR__ . '/../SsoClient.php';

$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);

if ($path === '/api/sso/login') {
    SsoClient::serveRedeem(function (array $identity) {
        if ($identity['email'] === 'nobody@example.com') {
            throw SsoRefused::noAccount();
        }
        if ($identity['email'] === 'trial@example.com') {
            throw new SsoRefused('Your trial has ended.', 'TRIAL_ENDED', 402, ['upgrade_url' => 'https://example.com/upgrade']);
        }
        if ($identity['email'] === 'boom@example.com') {
            throw new LogicException('database is down');
        }
        return ['token' => 'session-for-' . $identity['email'], 'context' => $identity['context']];
    });
} elseif ($path === '/api/sso/open') {
    SsoClient::serveLaunch(function () {
        return isset($_SERVER['HTTP_X_TEST_USER']) ? $_SERVER['HTTP_X_TEST_USER'] : null;
    });
} else {
    http_response_code(404);
}

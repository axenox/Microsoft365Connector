<?php

declare(strict_types=1);

namespace axenox\Microsoft365Connector\AzureGraphMock;

use GuzzleHttp\Psr7\Response;
use InvalidArgumentException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use RuntimeException;

/**
 * Uses the same test identity for local OIDC and Graph requests.
 */
final class MockServer
{
    public const TENANT = '35070000-0000-4000-8000-000000000010';
    public const CLIENT_ID = '35070000-0000-4000-8000-000000000020';
    private const TOKEN_LIFETIME = 3600;
    private const MAX_FORM_BYTES = 8192;

    private string $clientSecret;

    /**
     * Uses the approved installation URLs and its private runtime.
     */
    public function __construct(
        private MockRuntime $runtime,
        private string $baseUrl,
        private string $callback
    ) {
        $this->baseUrl = rtrim($baseUrl, '/') . '/';
        $this->clientSecret = $runtime->getClientSecret();
    }

    /**
     * Routes the request by HTTP method and path.
     */
    public function serve(ServerRequestInterface $request, string $path): ResponseInterface
    {
        $method = $request->getMethod();
        $query = $request->getQueryParams();
        $tenantPath = '/' . self::TENANT;
        $oauthPath = $tenantPath . '/oauth2/v2.0';
        if (strlen($request->getUri()->getQuery()) > self::MAX_FORM_BYTES) {
            return $this->sendJson(['error' => 'invalid_request'], 414);
        }
        if ($method === 'GET' && $path === $tenantPath . '/v2.0/.well-known/openid-configuration') {
            return $this->sendJson([
                'issuer' => $this->getIssuer(),
                'authorization_endpoint' => rtrim($this->baseUrl, '/') . $oauthPath . '/authorize',
                'token_endpoint' => rtrim($this->baseUrl, '/') . $oauthPath . '/token',
                'jwks_uri' => $this->baseUrl . 'jwks',
            ]);
        } elseif ($method === 'GET' && $path === '/jwks') {
            return $this->sendJson(['keys' => [$this->buildPublicKey($this->getSigningKey())]]);
        } elseif ($method === 'GET' && $path === $oauthPath . '/authorize') {
            return $this->authorize($query);
        } elseif ($method === 'POST' && $path === $oauthPath . '/token') {
            return $this->serveTokenRequest($request);
        } elseif ($method === 'GET' && strpos($path, '/v1.0/') === 0) {
            try {
                return $this->serveGraph($path, $query);
            } catch (InvalidArgumentException $exception) {
                return $this->sendJson(['error' => 'invalid_request', 'error_description' => 'Invalid OData query.'], 400);
            }
        }
        return $this->sendJson(['error' => 'not_found'], 404);
    }

    /**
     * Accepts only bounded URL-encoded token requests.
     */
    private function serveTokenRequest(ServerRequestInterface $request): ResponseInterface
    {
        $type = strtolower(trim(explode(';', $request->getHeaderLine('Content-Type'), 2)[0]));
        if ($type !== 'application/x-www-form-urlencoded') {
            return $this->sendJson(['error' => 'invalid_request'], 415);
        }
        $body = $request->getBody();
        $size = $body->getSize();
        if (($size !== null && $size > self::MAX_FORM_BYTES)
            || (int) $request->getHeaderLine('Content-Length') > self::MAX_FORM_BYTES
        ) {
            return $this->sendJson(['error' => 'invalid_request'], 413);
        }
        $form = '';
        while (!$body->eof() && strlen($form) <= self::MAX_FORM_BYTES) {
            $chunk = $body->read(self::MAX_FORM_BYTES + 1 - strlen($form));
            if ($chunk === '') {
                break;
            }
            $form .= $chunk;
        }
        if (strlen($form) > self::MAX_FORM_BYTES) {
            return $this->sendJson(['error' => 'invalid_request'], 413);
        }
        parse_str($form, $post);
        return $this->exchangeCode($post);
    }

    /**
     * Issues a short-lived code and returns the state unchanged.
     */
    private function authorize(array $query): ResponseInterface
    {
        $state = $query['state'] ?? null;
        $nonce = $query['nonce'] ?? null;
        if (($query['client_id'] ?? null) !== self::CLIENT_ID
            || ($query['redirect_uri'] ?? null) !== $this->callback
            || ($query['response_type'] ?? null) !== 'code'
            || !is_string($state) || $state === '' || strlen($state) > 1024
            || ($nonce !== null && (!is_string($nonce) || strlen($nonce) > 1024))
        ) {
            return $this->sendJson(['error' => 'invalid_request'], 400);
        }
        $code = bin2hex(random_bytes(32));
        $this->runtime->withLock(function () use ($code, $nonce): void {
            $codes = $this->readPendingCodes();
            $codes[hash('sha256', $code)] = ['expires' => time() + 120, 'nonce' => $nonce];
            $this->runtime->write('codes.json', json_encode(array_slice($codes, -100, null, true), JSON_THROW_ON_ERROR));
        });
        return new Response(302, [
            'Cache-Control' => 'no-store',
            'Referrer-Policy' => 'no-referrer',
            'Location' => $this->callback . '?' . http_build_query(['code' => $code, 'state' => $state]),
        ]);
    }

    /**
     * Removes the code before issuing a token so it cannot be reused.
     */
    private function exchangeCode(array $post): ResponseInterface
    {
        $secret = $post['client_secret'] ?? null;
        if (($post['client_id'] ?? null) !== self::CLIENT_ID
            || !is_string($secret) || !hash_equals($this->clientSecret, $secret)
        ) {
            return $this->sendJson(['error' => 'invalid_client'], 401);
        }
        $code = $post['code'] ?? null;
        if (($post['grant_type'] ?? null) !== 'authorization_code'
            || ($post['redirect_uri'] ?? null) !== $this->callback
            || !is_string($code) || !preg_match('/\A[0-9a-f]{64}\z/', $code)
        ) {
            return $this->sendJson(['error' => 'invalid_grant'], 400);
        }
        $hash = hash('sha256', $code);
        $entry = $this->runtime->withLock(function () use ($hash): ?array {
            $codes = $this->readPendingCodes();
            if (!isset($codes[$hash])) {
                return null;
            }
            $entry = $codes[$hash];
            unset($codes[$hash]);
            $this->runtime->write('codes.json', json_encode($codes, JSON_THROW_ON_ERROR));
            return $entry;
        });
        if ($entry === null) {
            return $this->sendJson(['error' => 'invalid_grant'], 400);
        }
        return $this->sendJson([
            'access_token' => bin2hex(random_bytes(32)),
            'token_type' => 'Bearer',
            'expires_in' => self::TOKEN_LIFETIME,
            'id_token' => $this->buildIdToken($this->readFixture(), $entry['nonce']),
        ]);
    }

    /**
     * Loads only unexpired codes. The caller holds the runtime lock.
     *
     * @return array<string,array{expires:int,nonce:?string}>
     */
    private function readPendingCodes(): array
    {
        $data = $this->runtime->read('codes.json') ?? '[]';
        $now = time();
        return array_filter(json_decode($data, true, 512, JSON_THROW_ON_ERROR), static fn (array $code): bool => $code['expires'] > $now);
    }

    /**
     * Reads the current profile on each request so the UPN, groups and user ID can change without a restart.
     *
     * A profile may contain an `identity` object. Its values replace the values of the global
     * `identity` (e.g. a different `id` to simulate another Entra account). The merged result
     * is available as `activeIdentity`.
     *
     * @return array<string,mixed>
     */
    private function readFixture(): array
    {
        $data = $this->runtime->read('fixture.json');
        if ($data === null) {
            throw new RuntimeException('Mock fixture is missing.');
        }
        $fixture = json_decode($data, true, 512, JSON_THROW_ON_ERROR);
        $profile = $fixture['profile'] ?? '';
        if (!is_string($profile) || !isset($fixture['profiles'][$profile])
            || !is_bool($fixture['accountEnabled'] ?? null) || !is_bool($fixture['graphUnavailable'] ?? null)
        ) {
            throw new RuntimeException('Invalid fixture profile or flags.');
        }
        $fixture['activeProfile'] = $fixture['profiles'][$profile];
        $override = $fixture['activeProfile']['identity'] ?? [];
        if (!is_array($override) || array_filter($override, static fn ($value): bool => !is_string($value)) !== []) {
            throw new RuntimeException('Profile identity must be an object with string values.');
        }
        $fixture['activeIdentity'] = array_merge($fixture['identity'], $override);
        if (!is_string($fixture['activeIdentity']['id'] ?? null) || $fixture['activeIdentity']['id'] === '') {
            throw new RuntimeException('Fixture identity needs an id.');
        }
        return $fixture;
    }

    /**
     * Signs the ID token with the private key that matches the public key in the JWKS.
     */
    private function buildIdToken(array $fixture, ?string $nonce): string
    {
        $key = $this->getSigningKey();
        $header = ['alg' => 'RS256', 'typ' => 'JWT', 'kid' => $this->buildPublicKey($key)['kid']];
        $now = time();
        $identity = $fixture['activeIdentity'];
        $claims = [
            'iss' => $this->getIssuer(),
            'aud' => self::CLIENT_ID,
            'tid' => self::TENANT,
            'sub' => $identity['id'],
            'oid' => $identity['id'],
            'preferred_username' => $fixture['activeProfile']['userPrincipalName'],
            'email' => $identity['mail'],
            'name' => $identity['displayName'],
            'iat' => $now,
            'nbf' => $now,
            'exp' => $now + self::TOKEN_LIFETIME,
            'ver' => '2.0',
        ];
        if (isset($identity['givenName'])) {
            $claims['given_name'] = $identity['givenName'];
        }
        if (isset($identity['surname'])) {
            $claims['family_name'] = $identity['surname'];
        }
        if ($nonce !== null) {
            $claims['nonce'] = $nonce;
        }
        $message = $this->base64Url(json_encode($header, JSON_THROW_ON_ERROR)) . '.'
            . $this->base64Url(json_encode($claims, JSON_THROW_ON_ERROR));
        if (!openssl_sign($message, $signature, $key, OPENSSL_ALGO_SHA256)) {
            throw new RuntimeException('Could not sign the mock ID token.');
        }
        return $message . '.' . $this->base64Url($signature);
    }

    /**
     * Creates an RSA test key on first use and saves it for later requests.
     */
    private function getSigningKey(): \OpenSSLAsymmetricKey
    {
        return $this->runtime->withLock(function (): \OpenSSLAsymmetricKey {
            $pem = $this->runtime->read('signing.pem');
            if ($pem !== null) {
                $key = openssl_pkey_get_private($pem);
                if ($key === false) {
                    throw new RuntimeException('Could not read the mock signing key.');
                }
                return $key;
            }
            $options = ['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048];
            if (DIRECTORY_SEPARATOR === '\\' && !getenv('OPENSSL_CONF')) {
                $bundledConfig = $this->findWindowsOpenSslConfig();
                if ($bundledConfig !== null) {
                    $options['config'] = $bundledConfig;
                }
            }
            $key = openssl_pkey_new($options);
            if ($key === false || !openssl_pkey_export($key, $pem, null, $options)) {
                throw new RuntimeException('Could not generate the mock signing key. Check the web server OpenSSL configuration.');
            }
            $this->runtime->write('signing.pem', $pem);
            return $key;
        });
    }

    /**
     * Finds the bundled configuration for PHP running directly or as an Apache module.
     */
    private function findWindowsOpenSslConfig(): ?string
    {
        $roots = [PHP_BINARY === '' ? '' : dirname(PHP_BINARY)];
        // Under mod_php, PHP_BINARY can point to Apache rather than the PHP installation.
        $extensionDir = ini_get('extension_dir');
        if ($extensionDir !== false && preg_match('~\A[A-Za-z]:[\\\\/]~', $extensionDir)) {
            $roots[] = dirname(rtrim($extensionDir, '\\/'));
        }

        foreach ($roots as $root) {
            if ($root === '') {
                continue;
            }
            $config = $root . '\\extras\\ssl\\openssl.cnf';
            if (is_file($config) && is_readable($config)) {
                return $config;
            }
        }
        return null;
    }

    /**
     * Builds the JWKS entry using only the public key.
     *
     * @return array<string,string>
     */
    private function buildPublicKey(\OpenSSLAsymmetricKey $key): array
    {
        $details = openssl_pkey_get_details($key);
        if (!isset($details['rsa']['n'], $details['rsa']['e'])) {
            throw new RuntimeException('Mock signing key is not an RSA key.');
        }
        return [
            'kid' => hash('sha256', $details['rsa']['n']),
            'kty' => 'RSA',
            'use' => 'sig',
            'alg' => 'RS256',
            'n' => $this->base64Url($details['rsa']['n']),
            'e' => $this->base64Url($details['rsa']['e']),
        ];
    }

    /**
     * Returns users or groups and reports a simulated outage separately from an empty result.
     */
    private function serveGraph(string $path, array $query): ResponseInterface
    {
        $fixture = $this->readFixture();
        $filter = $query['$filter'] ?? null;
        if ($filter !== null && (!is_string($filter) || strlen($filter) > 4096)) {
            throw new InvalidArgumentException('Invalid OData filter.');
        }
        $this->runtime->appendGraphLog(json_encode([
            'path' => $path,
            'filter' => $filter,
            'queryOptions' => array_values(array_intersect(['$filter', '$count', '$skip', '$top', '$select'], array_keys($query))),
        ], JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE) . PHP_EOL);

        if ($fixture['graphUnavailable']) {
            return $this->sendJson(['error' => ['code' => 'ServiceUnavailable', 'message' => 'Simulated Graph outage.']], 503);
        }
        if (preg_match('~\A/v1\.0/users(?:/(\$count))?/?\z~', $path, $users)) {
            $rows = [
                $fixture['activeIdentity'] + [
                    'userPrincipalName' => $fixture['activeProfile']['userPrincipalName'],
                    'accountEnabled' => $fixture['accountEnabled'],
                ],
                $fixture['otherUser'],
            ];
        } elseif (preg_match('~\A/v1\.0/users/([0-9a-f-]+)/memberOf(?:/(\$count))?/?\z~i', $path, $groups)) {
            if (strcasecmp($groups[1], $fixture['activeIdentity']['id']) === 0) {
                $rows = $fixture['activeProfile']['groups'];
            } elseif (strcasecmp($groups[1], $fixture['otherUser']['id']) === 0) {
                $rows = [];
            } else {
                return $this->sendJson(['error' => 'user_not_found'], 404);
            }
        } else {
            return $this->sendJson(['error' => 'not_found'], 404);
        }

        if ($filter !== null) {
            $rows = array_values(array_filter($rows, ODataFilter::compile($filter)));
        }
        $count = count($rows);
        if (isset($users[1]) || isset($groups[2])) {
            return new Response(200, ['Cache-Control' => 'no-store', 'Content-Type' => 'text/plain'], (string) $count);
        }
        $skip = $this->readPageOption($query, '$skip', 0);
        $top = $this->readPageOption($query, '$top', $count);
        $result = ['value' => array_slice($rows, $skip, $top)];
        if (($query['$count'] ?? null) === 'true') {
            $result['@odata.count'] = $count;
        }
        return $this->sendJson($result);
    }

    /**
     * Accepts only non-negative integers for paging options.
     */
    private function readPageOption(array $query, string $name, int $default): int
    {
        $value = $query[$name] ?? null;
        if ($value === null) {
            return $default;
        }
        if (!is_string($value) || !ctype_digit($value)) {
            throw new InvalidArgumentException('Invalid OData page option.');
        }
        return (int) $value;
    }

    /**
     * Provides the same issuer for the discovery document and ID token.
     */
    private function getIssuer(): string
    {
        return $this->baseUrl . self::TENANT . '/v2.0';
    }

    /**
     * Uses URL-safe Base64 without padding for JWT and JWKS values.
     */
    private function base64Url(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }

    /**
     * Sends a JSON response with the given HTTP status.
     */
    private function sendJson(array $body, int $status = 200): ResponseInterface
    {
        return new Response(
            $status,
            ['Cache-Control' => 'no-store', 'Content-Type' => 'application/json'],
            json_encode($body, JSON_THROW_ON_ERROR)
        );
    }
}

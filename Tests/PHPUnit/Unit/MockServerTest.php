<?php

declare(strict_types=1);

namespace axenox\Microsoft365Connector\Tests\PHPUnit\Unit;

use axenox\Microsoft365Connector\AzureGraphMock\MockRuntime;
use axenox\Microsoft365Connector\AzureGraphMock\MockServer;
use GuzzleHttp\Psr7\ServerRequest;
use PHPUnit\Framework\TestCase;

/**
 * Exercises the PSR-7 mock without a Workbench or live HTTP server.
 */
final class MockServerTest extends TestCase
{
    private const BASE = 'http://localhost/exface/api/azuregraphmock/';
    private const CALLBACK = 'http://localhost/exface/api/oauth2client';
    private string $directory;
    private MockRuntime $runtime;
    private MockServer $server;

    /**
     * {@inheritDoc}
     * @see TestCase::setUp()
     */
    protected function setUp(): void
    {
        $this->directory = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'azure-mock-' . bin2hex(random_bytes(12));
        mkdir($this->directory, 0700);
        mkdir($this->directory . '/webroot', 0700);
        mkdir($this->directory . '/state', 0700);
        $runtime = MockRuntime::open($this->directory . '/state', [$this->directory . '/webroot']);
        self::assertNotNull($runtime);
        $this->runtime = $runtime;
        $this->server = new MockServer($this->runtime, self::BASE, self::CALLBACK);
    }

    /**
     * {@inheritDoc}
     * @see TestCase::tearDown()
     */
    protected function tearDown(): void
    {
        $state = $this->directory . '/state';
        foreach (new \FilesystemIterator($state, \FilesystemIterator::SKIP_DOTS) as $file) {
            unlink($file->getPathname());
        }
        rmdir($state);
        rmdir($this->directory . '/webroot');
        rmdir($this->directory);
    }

    /**
     * Rejects a runtime inside a served root or one that encloses it.
     */
    public function testRejectsOverlappingRuntimePaths(): void
    {
        $root = $this->directory . '/webroot';
        self::assertNull(MockRuntime::open($root, [$root]));
        self::assertNull(MockRuntime::open($this->directory, [$root]));
        self::assertNull(MockRuntime::open('relative', [$root]));
    }

    /**
     * Advertises the installed route and does not cache discovery data.
     */
    public function testDiscoveryUsesTheFacadeUrl(): void
    {
        $path = '/' . MockServer::TENANT . '/v2.0/.well-known/openid-configuration';
        $response = $this->server->serve(new ServerRequest('GET', self::BASE . ltrim($path, '/')), $path);
        self::assertSame(200, $response->getStatusCode());
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        $body = json_decode((string) $response->getBody(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame(self::BASE . MockServer::TENANT . '/v2.0', $body['issuer']);
        self::assertSame(self::BASE . 'jwks', $body['jwks_uri']);
    }

    /**
     * Allows one exchange only, even when a new server instance handles the replay.
     */
    public function testCodeCanOnlyBeRedeemedOnce(): void
    {
        $oauth = '/' . MockServer::TENANT . '/oauth2/v2.0';
        $authorize = (new ServerRequest('GET', self::BASE . ltrim($oauth, '/') . '/authorize'))->withQueryParams([
            'client_id' => MockServer::CLIENT_ID,
            'response_type' => 'code',
            'redirect_uri' => self::CALLBACK,
            'state' => 'test-state',
        ]);
        $redirect = $this->server->serve($authorize, $oauth . '/authorize');
        self::assertSame(302, $redirect->getStatusCode());
        $location = $redirect->getHeaderLine('Location');
        self::assertStringStartsWith(self::CALLBACK . '?', $location);
        parse_str(parse_url($location, PHP_URL_QUERY), $parameters);
        self::assertSame('test-state', $parameters['state']);

        $form = http_build_query([
            'client_id' => MockServer::CLIENT_ID,
            'client_secret' => $this->runtime->getClientSecret(),
            'grant_type' => 'authorization_code',
            'redirect_uri' => self::CALLBACK,
            'code' => $parameters['code'],
        ]);
        $url = self::BASE . ltrim($oauth, '/') . '/token';
        $headers = ['Content-Type' => 'application/x-www-form-urlencoded'];
        $token = $this->server->serve(new ServerRequest('POST', $url, $headers, $form), $oauth . '/token');
        self::assertSame(200, $token->getStatusCode());
        self::assertArrayHasKey('id_token', json_decode((string) $token->getBody(), true, 512, JSON_THROW_ON_ERROR));

        $nextWorker = new MockServer($this->runtime, self::BASE, self::CALLBACK);
        $replay = $nextWorker->serve(new ServerRequest('POST', $url, $headers, $form), $oauth . '/token');
        self::assertSame(400, $replay->getStatusCode());
        self::assertSame('invalid_grant', json_decode((string) $replay->getBody(), true, 512, JSON_THROW_ON_ERROR)['error']);
    }

    /**
     * Applies OData filtering to the Graph count response.
     */
    public function testGraphCountAppliesTheFilter(): void
    {
        $path = '/v1.0/users/$count';
        $request = (new ServerRequest('GET', self::BASE . ltrim($path, '/')))->withQueryParams([
            '$filter' => "userPrincipalName in ('max.mustermann@example.com') and accountEnabled eq true",
        ]);
        $response = $this->server->serve($request, $path);
        self::assertSame(200, $response->getStatusCode());
        self::assertSame('text/plain', $response->getHeaderLine('Content-Type'));
        self::assertSame('1', (string) $response->getBody());
    }

    /**
     * Distinguishes disabled accounts and other users from an unavailable Graph API.
     */
    public function testGraphFixtureScenarios(): void
    {
        $fixture = json_decode($this->runtime->read('fixture.json'), true, 512, JSON_THROW_ON_ERROR);
        $fixture['accountEnabled'] = false;
        $this->runtime->withLock(fn () => $this->runtime->write('fixture.json', json_encode($fixture, JSON_THROW_ON_ERROR)));
        $users = '/v1.0/users/$count';
        $active = (new ServerRequest('GET', self::BASE . ltrim($users, '/')))->withQueryParams([
            '$filter' => "userPrincipalName eq 'max.mustermann@example.com' and accountEnabled eq true",
        ]);
        self::assertSame('0', (string) $this->server->serve($active, $users)->getBody());

        $groups = '/v1.0/users/' . $fixture['otherUser']['id'] . '/memberOf/$count';
        $response = $this->server->serve(new ServerRequest('GET', self::BASE . ltrim($groups, '/')), $groups);
        self::assertSame(200, $response->getStatusCode());
        self::assertSame('0', (string) $response->getBody());

        $fixture['graphUnavailable'] = true;
        $this->runtime->withLock(fn () => $this->runtime->write('fixture.json', json_encode($fixture, JSON_THROW_ON_ERROR)));
        self::assertSame(503, $this->server->serve($active, $users)->getStatusCode());
    }

    /**
     * Rejects an oversized token body before checking credentials.
     */
    public function testRejectsAnOversizedTokenForm(): void
    {
        $path = '/' . MockServer::TENANT . '/oauth2/v2.0/token';
        $request = new ServerRequest('POST', self::BASE . ltrim($path, '/'), [
            'Content-Type' => 'application/x-www-form-urlencoded',
        ], str_repeat('a', 8193));
        self::assertSame(413, $this->server->serve($request, $path)->getStatusCode());
    }
}

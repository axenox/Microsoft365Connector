<?php

declare(strict_types=1);

namespace axenox\Microsoft365Connector\Tests\PHPUnit\Unit;

use axenox\Microsoft365Connector\AzureGraphMock\MockAccess;
use PHPUnit\Framework\TestCase;

/**
 * Covers local request eligibility and route isolation.
 */
final class MockAccessTest extends TestCase
{
    /**
     * Accepts only direct loopback traffic with the configured HTTP authority.
     */
    public function testRequiresDirectLoopbackAndExactAuthority(): void
    {
        $url = 'http://localhost:8080/exface/';
        $server = ['HTTP_HOST' => 'localhost:8080', 'SERVER_ADDR' => '127.0.0.1', 'REMOTE_ADDR' => '::1'];
        self::assertTrue(MockAccess::isDirectLocalRequest($url, $server));
        self::assertFalse(MockAccess::isDirectLocalRequest($url, ['REMOTE_ADDR' => '192.0.2.1'] + $server));
        self::assertFalse(MockAccess::isDirectLocalRequest($url, ['SERVER_ADDR' => '192.0.2.1'] + $server));
        self::assertFalse(MockAccess::isDirectLocalRequest($url, ['HTTP_HOST' => 'localhost'] + $server));
        self::assertFalse(MockAccess::isDirectLocalRequest($url, ['HTTP_FORWARDED' => 'for=127.0.0.1'] + $server));
        self::assertFalse(MockAccess::isDirectLocalRequest($url, ['HTTP_X_FORWARDED_HOST' => 'localhost'] + $server));
        self::assertFalse(MockAccess::isDirectLocalRequest('http://localhost.example/exface/', $server));
    }

    /**
     * Strips the canonical prefix but does not accept another install path or route.
     */
    public function testMatchesOnlyTheCanonicalFacadePath(): void
    {
        $url = 'http://localhost/exface/api/azuregraphmock';
        self::assertSame('/jwks', MockAccess::getEndpointPath($url, '/exface/api/azuregraphmock/jwks'));
        self::assertNull(MockAccess::getEndpointPath($url, '/api/azuregraphmock/jwks'));
        self::assertNull(MockAccess::getEndpointPath($url, '/exface/api/azuregraphmock-other/jwks'));
    }
}

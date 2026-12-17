<?php

declare(strict_types=1);

namespace axenox\Microsoft365Connector\AzureGraphMock;

use exface\Core\Factories\ConfigurationFactory;
use exface\Core\Interfaces\WorkbenchInterface;

/**
 * Allows the test issuer only on an explicitly enabled, direct loopback installation.
 */
final class MockAccess
{
    public const ROUTE = 'api/azuregraphmock';
    public const CALLBACK_ROUTE = 'api/oauth2client';

    /**
     * Returns the private runtime or null when the installation or request is not eligible.
     * User config must not be able to activate this issuer.
     *
     * @param array<string,mixed> $server
     */
    public static function getRuntime(WorkbenchInterface $workbench, string $siteUrl, array $server): ?MockRuntime
    {
        $file = 'axenox.Microsoft365Connector.config.json';
        $files = $workbench->filemanager();
        $config = ConfigurationFactory::create($workbench)
            ->loadConfigFile(dirname(__DIR__) . '/Config/' . $file)
            ->loadConfigFile($files->getPathToConfigFolder() . '/' . $file);

        if ($config->getOption('AZURE_GRAPH_MOCK.ENABLED') !== true
            || !self::isDirectLocalRequest($siteUrl, $server)
            || $workbench->getConfig()->getOption('DEBUG.SHOW_REQUEST_DUMP') !== false
        ) {
            return null;
        }

        $path = $config->getOption('AZURE_GRAPH_MOCK.RUNTIME_PATH_ABSOLUTE');
        return MockRuntime::open(
            is_string($path) ? $path : '',
            [$server['DOCUMENT_ROOT'] ?? '', $files->getPathToBaseFolder()]
        );
    }

    /**
     * Requires both socket addresses and the canonical site authority to be local.
     *
     * @param array<string,mixed> $server
     */
    public static function isDirectLocalRequest(string $siteUrl, array $server): bool
    {
        $loopback = ['127.0.0.1', '::1'];
        if (!in_array($server['REMOTE_ADDR'] ?? null, $loopback, true)
            || !in_array($server['SERVER_ADDR'] ?? null, $loopback, true)
            || !preg_match('#\Ahttps?://((?:localhost|127\.0\.0\.1|\[::1\])(?::[0-9]{1,5})?)/(?:[A-Za-z0-9_~-][A-Za-z0-9._~-]*/)*\z#i', $siteUrl, $url)
            || strcasecmp($url[1], (string) ($server['HTTP_HOST'] ?? '')) !== 0
        ) {
            return false;
        }

        foreach ($server as $name => $value) {
            if ($name === 'HTTP_FORWARDED' || str_starts_with($name, 'HTTP_X_FORWARDED_')) {
                return false;
            }
        }
        return true;
    }

    /**
     * Returns the path relative to the exact mock route, including an optional install prefix.
     */
    public static function getEndpointPath(string $facadeUrl, string $requestPath): ?string
    {
        $prefix = parse_url($facadeUrl, PHP_URL_PATH);
        return is_string($prefix) && str_starts_with($requestPath, $prefix . '/')
            ? substr($requestPath, strlen($prefix))
            : null;
    }
}

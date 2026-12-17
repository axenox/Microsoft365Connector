<?php

declare(strict_types=1);

namespace axenox\Microsoft365Connector\AzureGraphMock;

use axenox\Microsoft365Connector\CommonLogic\Security\Authenticators\MicrosoftOAuth2Authenticator;
use exface\Core\Exceptions\Security\AuthenticationRuntimeError;
use GuzzleHttp\Client;
use League\OAuth2\Client\Provider\AbstractProvider;

/**
 * Sign in with a synthetic Microsoft 365 account on a local test installation only.
 * 
 * Keep the regular password authenticator enabled. Use the fixed mock `tenant` and `client_id`
 * from the local setup guide, and use only a dedicated `mock-` client secret.
 * 
 * ```json
 * {
 *   "class": "\\axenox\\Microsoft365Connector\\AzureGraphMock\\LocalMicrosoftOAuth2Authenticator",
 *   "id": "AZURE_AD_LOCAL_MOCK",
 *   "create_new_users": false
 * }
 * 
 * ```
 * 
 * Read more about the mock setup in [ManualTest_profiles.md](../Docs/developer_docs/AzureGraphMock/ManualTest_profiles.md).
 */
final class LocalMicrosoftOAuth2Authenticator extends MicrosoftOAuth2Authenticator
{
    /**
     * {@inheritDoc}
     *
     * Points discovery to the mock without changing the login flow or user mapping.
     *
     * @see MicrosoftOAuth2Authenticator::getOAuthProvider()
     */
    protected function getOAuthProvider(): AbstractProvider
    {
        $workbench = $this->getWorkbench();
        $siteUrl = $workbench->getUrl();
        if ($this->getRedirectUri() !== $siteUrl . MockAccess::CALLBACK_ROUTE
            || $this->getTenant() !== MockServer::TENANT
            || $this->getClientId() !== MockServer::CLIENT_ID
            || ($runtime = MockAccess::getRuntime($workbench, $siteUrl, $_SERVER)) === null
            || !hash_equals($runtime->getClientSecret(), (string) $this->getClientSecret())
        ) {
            throw new AuthenticationRuntimeError($this, 'Configure the mock authenticator on a local test installation only.');
        }
        $provider = parent::getOAuthProvider();
        $provider->urlLogin = $siteUrl . MockAccess::ROUTE . '/';
        $provider->setHttpClient(new Client([
            'proxy' => '',
            'allow_redirects' => false,
            'connect_timeout' => 3,
            'timeout' => 10,
        ]));
        return $provider;
    }
}
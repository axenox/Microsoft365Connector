<?php

declare(strict_types=1);

namespace axenox\Microsoft365Connector\Facades;

use axenox\Microsoft365Connector\AzureGraphMock\MockAccess;
use axenox\Microsoft365Connector\AzureGraphMock\MockServer;
use exface\Core\Facades\AbstractHttpFacade\AbstractHttpFacade;
use exface\Core\Facades\AbstractHttpFacade\Middleware\RequestIdNegotiator;
use GuzzleHttp\Psr7\Response;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Serves a synthetic Azure issuer and Graph fixture on a local test installation.
 */
final class AzureGraphMockFacade extends AbstractHttpFacade
{
    private const SERVER_ATTRIBUTE = self::class . '.server';
    private const PATH_ATTRIBUTE = self::class . '.path';

    /**
     * {@inheritDoc}
     * @see AbstractHttpFacade::getUrlRouteDefault()
     */
    public function getUrlRouteDefault(): string
    {
        return MockAccess::ROUTE;
    }

    /**
     * {@inheritDoc}
     *
     * Rejects unavailable routes before starting the facade's middleware and request logging.
     *
     * @see AbstractHttpFacade::handle()
     */
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        if ($request->getAttribute(self::SERVER_ATTRIBUTE) === null) {
            $workbench = $this->getWorkbench();
            try {
                $siteUrl = $this->buildUrlToSiteRoot();
                $facadeUrl = $siteUrl . $this->getUrlRouteDefault();
                $path = MockAccess::getEndpointPath($facadeUrl, $request->getUri()->getPath());
                $runtime = $path === null
                    ? null
                    : MockAccess::getRuntime($workbench, $siteUrl, $request->getServerParams());
                if ($runtime === null) {
                    return new Response(404, ['Cache-Control' => 'no-store']);
                }

                if (!$workbench->isStarted()) {
                    $workbench->start();
                }
                // Starting the Workbench can load overrides that the parent HTTP handler would use for request dumps.
                if ($workbench->getConfig()->getOption('DEBUG.SHOW_REQUEST_DUMP') !== false) {
                    return new Response(404, ['Cache-Control' => 'no-store']);
                }
            } catch (\Exception) {
                $workbench->getLogger()->error('AzureGraphMock: cannot initialize the local mock facade.');
                return new Response(404, ['Cache-Control' => 'no-store']);
            }

            $workbench->getLogger()->warning('AzureGraphMock is active on this local test installation.');
            $request = $request
                ->withAttribute(self::SERVER_ATTRIBUTE, [$runtime, $facadeUrl, $siteUrl . MockAccess::CALLBACK_ROUTE])
                ->withAttribute(self::PATH_ATTRIBUTE, $path);
        }
        return parent::handle($request);
    }

    /**
     * {@inheritDoc}
     *
     * OAuth/Graph calls do not use PowerUI credentials; normal facade authorization still applies.
     *
     * @see AbstractHttpFacade::getMiddleware()
     */
    protected function getMiddleware(): array
    {
        return [new RequestIdNegotiator(
            RequestIdNegotiator::X_REQUEST_ID,
            $this->getWorkbench()->getContext()->getScopeRequest()
        )];
    }

    /**
     * {@inheritDoc}
     * @see AbstractHttpFacade::createResponse()
     */
    protected function createResponse(ServerRequestInterface $request): ResponseInterface
    {
        [$runtime, $facadeUrl, $callback] = $request->getAttribute(self::SERVER_ATTRIBUTE);
        $server = new MockServer($runtime, $facadeUrl, $callback);
        $response = $server->serve($request, $request->getAttribute(self::PATH_ATTRIBUTE));
        foreach ($this->buildHeadersCommon() as $header => $value) {
            if (!$response->hasHeader($header)) {
                $response = $response->withHeader($header, $value);
            }
        }
        return $response;
    }

    /**
     * {@inheritDoc}
     * @see AbstractHttpFacade::createResponseFromError()
     */
    protected function createResponseFromError(\Throwable $exception, ServerRequestInterface $request = null): ResponseInterface
    {
        return parent::createResponseFromError($exception, $request)
            ->withBody((new Response())->getBody())
            ->withHeader('Cache-Control', 'no-store');
    }
}

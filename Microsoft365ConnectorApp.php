<?php

namespace axenox\Microsoft365Connector;

use axenox\Microsoft365Connector\Facades\AzureGraphMockFacade;
use exface\Core\CommonLogic\Model\App;
use exface\Core\Facades\AbstractHttpFacade\HttpFacadeInstaller;
use exface\Core\Factories\FacadeFactory;
use exface\Core\Interfaces\InstallerInterface;

/**
 * Installs the Microsoft 365 connector model and local mock route.
 */
class Microsoft365ConnectorApp extends App
{
    /**
     * {@inheritDoc}
     * @see App::getInstaller()
     */
    public function getInstaller(InstallerInterface $injected_installer = null)
    {
        $installer = parent::getInstaller($injected_installer);
        $routeInstaller = new HttpFacadeInstaller($this->getSelector());
        $routeInstaller->setFacade(FacadeFactory::createFromString(AzureGraphMockFacade::class, $this->getWorkbench()));
        $installer->addInstaller($routeInstaller);
        return $installer;
    }
}

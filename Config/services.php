<?php

declare(strict_types=1);

use Mautic\CoreBundle\DependencyInjection\MauticCoreExtension;
use MauticPlugin\MauticSecurityPatcheBundle\EventListener\UploadGuardSubscriber;
use MauticPlugin\MauticSecurityPatcheBundle\Log\PhpTagLogProcessor;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;

use function Symfony\Component\DependencyInjection\Loader\Configurator\service;

return function (ContainerConfigurator $configurator): void {
    $services = $configurator->services()
        ->defaults()
        ->autowire()
        ->autoconfigure()
        ->public();

    $services->load('MauticPlugin\\MauticSecurityPatcheBundle\\', '../')
        ->exclude('../{'.implode(',', MauticCoreExtension::DEFAULT_EXCLUDES).'}');

    // Sem atributo channel/handler: o processor entra em todos os canais de log.
    $services->set(PhpTagLogProcessor::class)
        ->tag('monolog.processor');

    // Canal "mautic": grava a partir de NOTICE/WARNING. O canal padrão só grava erros.
    $services->set(UploadGuardSubscriber::class)
        ->arg('$logger', service('monolog.logger.mautic'));
};

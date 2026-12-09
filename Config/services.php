<?php

declare(strict_types=1);

use Mautic\CoreBundle\DependencyInjection\MauticCoreExtension;
use MauticPlugin\MauticSecurityPatcheBundle\Admin\AdminWatch;
use MauticPlugin\MauticSecurityPatcheBundle\Alert\AlertThrottle;
use MauticPlugin\MauticSecurityPatcheBundle\Alert\SecurityAlerter;
use MauticPlugin\MauticSecurityPatcheBundle\EventListener\SessionGuardSubscriber;
use MauticPlugin\MauticSecurityPatcheBundle\Integration\SecurityPatcheIntegration;
use MauticPlugin\MauticSecurityPatcheBundle\Integration\Support\ConfigSupport;
use MauticPlugin\MauticSecurityPatcheBundle\EventListener\UploadGuardSubscriber;
use MauticPlugin\MauticSecurityPatcheBundle\Log\PhpTagLogProcessor;
use MauticPlugin\MauticSecurityPatcheBundle\Scan\PublicPhpScanner;
use MauticPlugin\MauticSecurityPatcheBundle\SelfTest\ExposureSelfTest;
use MauticPlugin\MauticSecurityPatcheBundle\Session\SessionBindingStore;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;

use function Symfony\Component\DependencyInjection\Loader\Configurator\service;
use function Symfony\Component\DependencyInjection\Loader\Configurator\service_locator;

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
        ->arg('$logger', service('monolog.logger.mautic'))
        // Sob demanda: o subscriber roda em toda requisição, o alerta só numa recusa.
        ->arg('$alerters', service_locator([SecurityAlerter::class => service(SecurityAlerter::class)]));

    // Fora de var/cache para o estado sobreviver ao cache:clear.
    $services->set(AlertThrottle::class)
        ->arg('$stateDir', '%kernel.project_dir%/var/security-patche');

    $services->set(SecurityAlerter::class)
        ->arg('$logger', service('monolog.logger.mautic'))
        ->arg('$mailer', service('mailer.mailer'))
        ->arg('$pluginVersion', (require __DIR__.'/config.php')['version']);

    $services->set(ExposureSelfTest::class)
        ->arg('$applicationDir', '%mautic.application_dir%')
        ->arg('$logsDir', '%kernel.logs_dir%');

    $services->set(PublicPhpScanner::class)
        ->arg('$applicationDir', '%mautic.application_dir%')
        ->arg('$logsDir', '%kernel.logs_dir%');

    // Fora do armazenamento de sessões do PHP: quem edita a sessão não edita o vínculo.
    $services->set(SessionBindingStore::class)
        ->arg('$stateDir', '%kernel.project_dir%/var/security-patche/sessions');

    $services->set(SessionGuardSubscriber::class)
        ->arg('$logger', service('monolog.logger.mautic'))
        ->arg('$alerters', service_locator([SecurityAlerter::class => service(SecurityAlerter::class)]));

    $services->set(AdminWatch::class)
        ->arg('$stateDir', '%kernel.project_dir%/var/security-patche');

    // Card na página de Plugins (mesmas tags do DialogHSMBundle). A página acha a
    // integração pelo nome do arquivo (SecurityPatcheIntegration.php → SecurityPatche)
    // e busca o serviço público mautic.integration.securitypatche.
    $services->set(SecurityPatcheIntegration::class)
        ->tag('mautic.integration')
        ->tag('mautic.basic_integration');
    $services->alias('mautic.integration.securitypatche', SecurityPatcheIntegration::class)->public();

    $services->set(ConfigSupport::class)
        ->tag('mautic.config_integration');
};

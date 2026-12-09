<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Integration\Support;

use Mautic\IntegrationsBundle\Integration\DefaultConfigFormTrait;
use Mautic\IntegrationsBundle\Integration\Interfaces\ConfigFormFeatureSettingsInterface;
use Mautic\IntegrationsBundle\Integration\Interfaces\ConfigFormInterface;
use MauticPlugin\MauticSecurityPatcheBundle\Form\Type\ConfigFeaturesType;
use MauticPlugin\MauticSecurityPatcheBundle\Integration\SecurityPatcheIntegration;

/**
 * As opções ficam em featureSettings, que o Mautic grava sem cifrar: um campo
 * em api_keys seria cifrado com a secret_key e deixaria de ser lido quando ela
 * fosse trocada, calando os alertas.
 */
class ConfigSupport extends SecurityPatcheIntegration implements ConfigFormInterface, ConfigFormFeatureSettingsInterface
{
    use DefaultConfigFormTrait;

    public function getFeatureSettingsConfigFormName(): string
    {
        return ConfigFeaturesType::class;
    }
}

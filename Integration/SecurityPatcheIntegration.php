<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Integration;

use Mautic\IntegrationsBundle\Integration\BasicIntegration;
use Mautic\IntegrationsBundle\Integration\ConfigurationTrait;
use Mautic\IntegrationsBundle\Integration\Interfaces\BasicInterface;

/**
 * Card do plugin na página de Plugins do Mautic, onde fica o e-mail do
 * responsável pela instância.
 */
class SecurityPatcheIntegration extends BasicIntegration implements BasicInterface
{
    use ConfigurationTrait;

    public const NAME         = 'SecurityPatche';
    public const DISPLAY_NAME = 'Mautic Security Patche';

    public function getName(): string
    {
        return self::NAME;
    }

    public function getDisplayName(): string
    {
        return self::DISPLAY_NAME;
    }

    public function getIcon(): string
    {
        return 'plugins/MauticSecurityPatcheBundle/Assets/img/icon.png';
    }
}

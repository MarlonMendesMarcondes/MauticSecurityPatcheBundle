<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Alert;

use Mautic\CoreBundle\Helper\CoreParametersHelper;
use Mautic\IntegrationsBundle\Helper\IntegrationsHelper;
use MauticPlugin\MauticSecurityPatcheBundle\Integration\SecurityPatcheIntegration;

/**
 * Quem é avisado dos alertas: o(s) e-mail(s) do responsável cadastrado(s) no
 * card do plugin (página de Plugins) mais os de security_alert_email no
 * local.php. Nunca todos os admins: alerta para todo mundo vira alarme geral.
 */
class ResponsibleContacts
{
    public const FIELD = 'responsible_emails';

    public function __construct(
        private IntegrationsHelper $integrationsHelper,
        private CoreParametersHelper $parameters,
    ) {
    }

    /**
     * @return string[] e-mails válidos, sem repetição, em minúsculas
     */
    public function emails(): array
    {
        $fromPlugin = '';

        try {
            $settings   = $this->integrationsHelper->getIntegration(SecurityPatcheIntegration::NAME)->getIntegrationConfiguration()->getFeatureSettings();
            $fromPlugin = (string) ($settings['integration'][self::FIELD] ?? '');
        } catch (\Throwable) {
            // Card ainda não salvo: só o local.php vale.
        }

        $extra = $this->parameters->get('security_alert_email', []);
        $extra = is_array($extra) ? implode(',', array_map('strval', $extra)) : (string) $extra;

        $emails = array_map('strtolower', array_merge(self::split($fromPlugin), self::split($extra)));

        return array_values(array_unique(array_filter($emails, static fn (string $e): bool => false !== filter_var($e, FILTER_VALIDATE_EMAIL))));
    }

    /**
     * @return string[]
     */
    public static function split(string $value): array
    {
        return array_values(array_filter(array_map('trim', preg_split('/[,;\s]+/', $value) ?: []), static fn (string $v): bool => '' !== $v));
    }
}

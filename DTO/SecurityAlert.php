<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\DTO;

/**
 * Um alerta de segurança. Fica em DTO/ porque o carregamento automático de
 * serviços ignora essa pasta: um objeto de valor com escalares no construtor
 * não pode virar serviço.
 */
final class SecurityAlert
{
    public const SEVERITY_WARNING  = 'warning';
    public const SEVERITY_CRITICAL = 'critical';

    /**
     * @param string                $type      identificador estável (ex.: upload_blocked)
     * @param string                $title     frase curta para a notificação
     * @param array<string, scalar> $details   dados do alerta, enviados como vieram no webhook
     * @param string                $dedupeKey alertas com o mesmo tipo e chave são agrupados
     */
    public function __construct(
        public readonly string $type,
        public readonly string $title,
        public readonly array $details = [],
        public readonly string $severity = self::SEVERITY_CRITICAL,
        public readonly string $dedupeKey = '',
    ) {
    }

    public function throttleKey(): string
    {
        return $this->type.'|'.$this->dedupeKey;
    }
}

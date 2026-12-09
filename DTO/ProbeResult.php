<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\DTO;

/**
 * Resultado de uma verificação do autoteste de exposição.
 */
final class ProbeResult
{
    public const OK      = 'ok';
    public const EXPOSED = 'exposto';
    public const SKIPPED = 'ignorado';
    public const ERROR   = 'erro';

    public function __construct(
        public readonly string $id,
        public readonly string $label,
        public readonly string $url,
        public readonly string $status,
        public readonly ?int $httpCode = null,
        public readonly string $note = '',
    ) {
    }

    public function isExposed(): bool
    {
        return self::EXPOSED === $this->status;
    }
}

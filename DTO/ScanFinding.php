<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\DTO;

/**
 * Arquivo suspeito encontrado pela varredura.
 */
final class ScanFinding
{
    public function __construct(
        public readonly string $path,
        public readonly string $reason,
        public readonly int $modifiedAt,
        public readonly int $size,
    ) {
    }
}

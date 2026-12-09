<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Scan;

/**
 * Procura tags PHP dentro de um arquivo, lendo em blocos (arquivos grandes não
 * vão inteiros para a memória) e com sobreposição entre blocos, para não
 * perder uma tag partida no meio.
 */
final class PhpTagDetector
{
    private const CHUNK_BYTES = 1048576;

    /**
     * @param string[] $needles procurados sem diferenciar maiúsculas
     */
    public static function fileContains(string $path, array $needles): bool
    {
        $handle = @fopen($path, 'rb');

        if (false === $handle || [] === $needles) {
            return false;
        }

        $overlap = max(array_map('strlen', $needles)) - 1;
        $tail    = '';

        try {
            while (!feof($handle)) {
                $chunk = fread($handle, self::CHUNK_BYTES);

                if (false === $chunk || '' === $chunk) {
                    break;
                }

                $window = $tail.$chunk;

                foreach ($needles as $needle) {
                    if (false !== stripos($window, $needle)) {
                        return true;
                    }
                }

                $tail = $overlap > 0 ? substr($window, -$overlap) : '';
            }
        } finally {
            fclose($handle);
        }

        return false;
    }
}

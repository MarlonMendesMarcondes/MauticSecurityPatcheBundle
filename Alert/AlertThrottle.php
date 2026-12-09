<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Alert;

/**
 * Lembra quando cada alerta foi enviado pela última vez, num arquivo JSON fora
 * do cache do Symfony (sobrevive ao cache:clear).
 */
class AlertThrottle
{
    private const FILE = 'alerts-sent.json';

    public function __construct(private string $stateDir)
    {
    }

    /**
     * Registra o envio e devolve true se o alerta pode sair agora.
     */
    public function acquire(string $key, int $windowSeconds, ?int $now = null): bool
    {
        $now ??= time();

        if ($windowSeconds <= 0) {
            return true;
        }

        if (!is_dir($this->stateDir) && !@mkdir($this->stateDir, 0750, true) && !is_dir($this->stateDir)) {
            // Sem onde guardar o estado: melhor alertar a mais do que calar.
            return true;
        }

        $handle = @fopen($this->stateDir.'/'.self::FILE, 'c+');

        if (false === $handle) {
            return true;
        }

        try {
            flock($handle, LOCK_EX);
            $state = json_decode((string) stream_get_contents($handle), true);
            $state = is_array($state) ? $state : [];
            $hash  = sha1($key);

            if (isset($state[$hash]) && is_int($state[$hash]) && $now - $state[$hash] < $windowSeconds) {
                return false;
            }

            $state[$hash] = $now;
            // Descarta o que já passou da janela, para o arquivo não crescer sem limite.
            $state = array_filter($state, static fn ($sentAt): bool => is_int($sentAt) && $now - $sentAt < max($windowSeconds, 86400));

            ftruncate($handle, 0);
            rewind($handle);
            fwrite($handle, (string) json_encode($state));
            fflush($handle);

            return true;
        } finally {
            flock($handle, LOCK_UN);
            fclose($handle);
        }
    }
}

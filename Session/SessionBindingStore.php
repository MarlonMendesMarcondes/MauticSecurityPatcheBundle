<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Session;

/**
 * Guarda, fora da sessão, qual usuário fez login em cada sessão.
 *
 * Um arquivo por sessão, com o nome = sha256 do id (o id não fica gravado).
 * Fica fora do armazenamento de sessões do PHP de propósito: quem edita o
 * arquivo de sessão para trocar de usuário não muda o vínculo.
 */
class SessionBindingStore
{
    public const MIN_MAX_AGE = 604800;

    // Atualiza a data do vínculo no máximo uma vez por hora, para não gravar em toda requisição.
    private const TOUCH_INTERVAL = 3600;

    public function __construct(private string $stateDir)
    {
    }

    public function bind(string $sessionId, int $userId, ?int $now = null): void
    {
        if ('' === $sessionId || !$this->ensureDir()) {
            return;
        }

        $path = $this->path($sessionId);
        @file_put_contents($path, (string) $userId, LOCK_EX);
        @chmod($path, 0600);

        if (null !== $now) {
            @touch($path, $now);
        }
    }

    /**
     * Id do usuário que fez login na sessão, ou null se não houver vínculo.
     */
    public function userIdFor(string $sessionId, ?int $now = null): ?int
    {
        if ('' === $sessionId) {
            return null;
        }

        $path = $this->path($sessionId);

        if (!is_file($path)) {
            return null;
        }

        $content = trim((string) @file_get_contents($path));

        if (!ctype_digit($content)) {
            return null;
        }

        $now ??= time();

        if ($now - (int) @filemtime($path) > self::TOUCH_INTERVAL) {
            @touch($path, $now);
        }

        return (int) $content;
    }

    public function forget(string $sessionId): void
    {
        if ('' !== $sessionId) {
            @unlink($this->path($sessionId));
        }
    }

    /**
     * Apaga vínculos sem uso há mais de $maxAge segundos.
     */
    public function collectGarbage(int $maxAge, ?int $now = null): int
    {
        $now ??= time();
        $removed = 0;

        foreach ((array) glob($this->stateDir.'/*.bind') as $file) {
            if (is_string($file) && $now - (int) @filemtime($file) > $maxAge && @unlink($file)) {
                ++$removed;
            }
        }

        return $removed;
    }

    private function path(string $sessionId): string
    {
        return $this->stateDir.'/'.hash('sha256', $sessionId).'.bind';
    }

    private function ensureDir(): bool
    {
        return is_dir($this->stateDir) || @mkdir($this->stateDir, 0700, true) || is_dir($this->stateDir);
    }
}

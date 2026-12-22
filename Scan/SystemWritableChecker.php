<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Scan;

use Mautic\CoreBundle\Helper\CoreParametersHelper;
use MauticPlugin\MauticSecurityPatcheBundle\DTO\ScanFinding;

/**
 * Confere o que o usuário do PHP consegue escrever fora do Mautic.
 *
 * Quem executa código pelo PHP vira esse usuário. Se ele grava em uma pasta de
 * binários do sistema, em um módulo do servidor web ou em um script que o cron
 * do root executa, troca o arquivo e vira root na próxima execução. Isso já
 * aconteceu por um `chown -R` rodado na pasta errada (/usr/sbin inteiro e
 * /usr/local/lsws de dono nobody), e só foi percebido semanas depois.
 *
 * O teste usa is_writable() com o próprio usuário do processo, então só vale
 * rodando como o usuário do PHP (o cron do mautic:security:scan). Como root
 * tudo é gravável: a checagem não roda e o comando avisa.
 */
class SystemWritableChecker
{
    // Pastas que o root (ou o servidor web, como root) usa para executar ou carregar código.
    // Só as que existem são conferidas; curingas são expandidos.
    public const DIRECTORIES = [
        '/bin', '/sbin', '/usr/bin', '/usr/sbin', '/usr/local/bin', '/usr/local/sbin',
        '/usr/lib', '/usr/lib64', '/usr/libexec', '/usr/local/lib', '/usr/lib/systemd/system', '/usr/share',
        '/usr/lib/x86_64-linux-gnu', '/usr/lib/aarch64-linux-gnu', '/usr/lib/openssh', '/usr/lib/systemd',
        '/etc', '/etc/cron.d', '/etc/cron.hourly', '/etc/cron.daily', '/etc/cron.weekly', '/etc/cron.monthly',
        '/etc/systemd/system', '/etc/sudoers.d', '/etc/pam.d', '/etc/ssh', '/etc/ld.so.conf.d', '/etc/profile.d',
        '/var/spool/cron', '/var/spool/cron/crontabs', '/root',
        '/usr/local/lsws', '/usr/local/lsws/bin', '/usr/local/lsws/conf', '/usr/local/lsws/modules',
        '/usr/local/lsws/lsns', '/usr/local/lsws/fcgi-bin', '/usr/local/lsws/admin', '/usr/local/lsws/admin/html',
        '/usr/local/lsws/admin/fcgi-bin', '/usr/local/lsws/add-ons', '/usr/local/lsws/lib', '/usr/local/lsws/share',
        '/usr/local/lsws/lsphp*', '/usr/local/lsws/lsphp*/bin', '/usr/local/lsws/lsphp*/etc/php/*/litespeed',
        '/usr/local/lsws/lsphp*/etc/php/*/mods-available',
        '/etc/apache2', '/etc/nginx', '/etc/php',
    ];

    // Pastas em que também cada arquivo é conferido (dono errado em arquivo com pasta certa).
    // As de bibliotecas entram porque o sshd e os outros processos do root carregam as .so delas.
    public const FILE_DIRECTORIES = [
        '/usr/bin', '/usr/sbin', '/usr/local/bin', '/usr/local/sbin', '/usr/libexec',
        '/usr/lib/x86_64-linux-gnu', '/usr/lib/aarch64-linux-gnu', '/usr/lib/x86_64-linux-gnu/security',
        '/usr/lib/openssh', '/usr/lib/systemd', '/usr/lib/systemd/system',
        '/etc/cron.d', '/etc/cron.hourly', '/etc/cron.daily', '/etc/cron.weekly', '/etc/cron.monthly',
        '/etc/systemd/system', '/etc/sudoers.d', '/etc/pam.d', '/etc/ssh',
        '/usr/local/lsws/bin', '/usr/local/lsws/conf', '/usr/local/lsws/modules', '/usr/local/lsws/lsns',
        '/usr/local/lsws/fcgi-bin', '/usr/local/lsws/admin/fcgi-bin', '/usr/local/lsws/lsphp*/bin',
        '/usr/local/lsws/lsphp*/etc/php/*/litespeed', '/usr/local/lsws/lsphp*/etc/php/*/mods-available',
    ];

    public const SINGLE_FILES = ['/etc/crontab', '/etc/passwd', '/etc/shadow', '/etc/sudoers', '/etc/ld.so.preload'];

    // Agendamentos com usuário na linha (formato do /etc/crontab).
    public const CRON_FILES = ['/etc/crontab', '/etc/cron.d/*'];

    public const SYSTEMD_UNITS = ['/etc/systemd/system/*.service', '/etc/systemd/system/*.timer'];

    private const EXAMPLES = 5;

    /**
     * @param string[] $directories
     * @param string[] $fileDirectories
     * @param string[] $singleFiles
     * @param string[] $cronFiles
     * @param string[] $systemdUnits
     */
    public function __construct(
        private CoreParametersHelper $parameters,
        private array $directories = self::DIRECTORIES,
        private array $fileDirectories = self::FILE_DIRECTORIES,
        private array $singleFiles = self::SINGLE_FILES,
        private array $cronFiles = self::CRON_FILES,
        private array $systemdUnits = self::SYSTEMD_UNITS,
        private ?bool $privileged = null,
    ) {
    }

    /**
     * Como root, is_writable() é sempre verdadeiro: o resultado não diria nada.
     */
    public function isPrivileged(): bool
    {
        return $this->privileged ?? (function_exists('posix_geteuid') && 0 === posix_geteuid());
    }

    /**
     * @return ScanFinding[]
     */
    public function check(): array
    {
        if ($this->isPrivileged()) {
            return [];
        }

        $findings = [];

        foreach ($this->expand($this->directories) as $dir) {
            if (is_dir($dir) && is_writable($dir)) {
                $findings[$dir] = $this->finding($dir, 'pasta do sistema gravável pelo usuário do PHP'.$this->owner($dir));
            }
        }

        foreach ($this->expand($this->fileDirectories) as $dir) {
            $writable = $this->writableFilesIn($dir);

            if ([] !== $writable) {
                $examples = implode(', ', array_slice(array_map('basename', $writable), 0, self::EXAMPLES));
                $reason   = sprintf('%d arquivo(s) gravável(is) pelo usuário do PHP (ex.: %s)%s', count($writable), $examples, $this->owner($writable[0]));
                // A pasta inteira já gravável continua um achado só, com os dois motivos.
                $findings[$dir] = isset($findings[$dir])
                    ? $this->finding($dir, $findings[$dir]->reason.'; '.$reason)
                    : $this->finding($dir, $reason);
            }
        }

        foreach ($this->singleFiles as $file) {
            if (is_file($file) && is_writable($file)) {
                $findings[$file] ??= $this->finding($file, 'arquivo do sistema gravável pelo usuário do PHP'.$this->owner($file));
            }
        }

        foreach ($this->rootScheduledPaths() as $path => $source) {
            if (is_writable($path)) {
                $findings[$path] ??= $this->finding($path, 'executado como root ('.$source.') e gravável pelo usuário do PHP'.$this->owner($path));
            }
        }

        $ignored  = array_map('strval', (array) $this->parameters->get('security_scan_ignore', []));
        $findings = array_filter($findings, static fn (ScanFinding $f): bool => !in_array($f->path, $ignored, true));

        ksort($findings);

        return array_values($findings);
    }

    /**
     * Arquivos que o root executa pelo cron e pelo systemd: um script gravável
     * pelo usuário do PHP é uma porta direta para root.
     *
     * @return array<string, string> caminho => origem
     */
    private function rootScheduledPaths(): array
    {
        $paths = [];

        foreach ($this->expand($this->cronFiles) as $file) {
            foreach ($this->lines($file) as $line) {
                // minuto hora dia mês semana usuário comando — ou @reboot/@daily usuário comando
                if (!preg_match('/^(?:@\w+|(?:\S+\s+){5})\s*(\S+)\s+(.+)$/', $line, $m) || 'root' !== $m[1]) {
                    continue;
                }

                foreach ($this->absolutePaths($m[2]) as $path) {
                    $paths[$path] ??= 'cron '.$file;
                }
            }
        }

        foreach ($this->expand($this->systemdUnits) as $unit) {
            $lines = $this->lines($unit);
            $user  = 'root';

            foreach ($lines as $line) {
                if (preg_match('/^User\s*=\s*(\S+)/', $line, $m)) {
                    $user = $m[1];
                }
            }

            if ('root' !== $user && '0' !== $user) {
                continue;
            }

            foreach ($lines as $line) {
                if (preg_match('/^Exec\w*\s*=\s*[-@:+!]*(.+)$/', $line, $m)) {
                    foreach ($this->absolutePaths($m[1]) as $path) {
                        $paths[$path] ??= 'systemd '.basename($unit);
                    }
                }
            }
        }

        return $paths;
    }

    /**
     * Arquivos citados no comando (script, binário, bin/console do Mautic).
     * Pastas ficam de fora: root rodando `chown -R` numa pasta do site não
     * executa nada dela.
     *
     * @return string[]
     */
    private function absolutePaths(string $command): array
    {
        preg_match_all('#(?<![\w.~/-])/[\w.+@%-]+(?:/[\w.+@%-]+)*#', $command, $m);

        return array_values(array_filter(array_unique($m[0]), static fn (string $p): bool => !str_starts_with($p, '/dev/') && !str_starts_with($p, '/proc/') && is_file($p)));
    }

    /**
     * @return string[]
     */
    private function writableFilesIn(string $dir): array
    {
        if (!is_dir($dir) || !is_readable($dir)) {
            return [];
        }

        $writable = [];

        foreach (new \FilesystemIterator($dir, \FilesystemIterator::SKIP_DOTS) as $file) {
            /** @var \SplFileInfo $file */
            // Link simbólico aponta para outro arquivo, que é conferido no lugar dele.
            if (!$file->isLink() && $file->isFile() && is_writable($file->getPathname())) {
                $writable[] = $file->getPathname();
            }
        }

        sort($writable);

        return $writable;
    }

    /**
     * @param string[] $patterns
     *
     * @return string[]
     */
    private function expand(array $patterns): array
    {
        $paths = [];

        foreach ($patterns as $pattern) {
            $matches = str_contains($pattern, '*') ? (glob($pattern) ?: []) : [$pattern];

            foreach ($matches as $path) {
                if (!file_exists($path)) {
                    continue;
                }

                // /sbin -> usr/sbin: um achado só, no caminho real.
                $paths[realpath($path) ?: $path] = true;
            }
        }

        return array_keys($paths);
    }

    /**
     * @return string[]
     */
    private function lines(string $file): array
    {
        if (!is_file($file) || !is_readable($file)) {
            return [];
        }

        $lines = [];

        foreach (file($file, FILE_IGNORE_NEW_LINES) ?: [] as $line) {
            $line = trim($line);

            if ('' !== $line && !str_starts_with($line, '#')) {
                $lines[] = $line;
            }
        }

        return $lines;
    }

    private function owner(string $path): string
    {
        $uid = @fileowner($path);

        if (false === $uid) {
            return '';
        }

        $name = function_exists('posix_getpwuid') ? (posix_getpwuid($uid)['name'] ?? (string) $uid) : (string) $uid;

        return ' — dono '.$name;
    }

    private function finding(string $path, string $reason): ScanFinding
    {
        return new ScanFinding($path, $reason, (int) @filemtime($path), 0);
    }
}

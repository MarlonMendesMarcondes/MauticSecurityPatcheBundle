<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Scan;

use Mautic\CoreBundle\Helper\CoreParametersHelper;
use MauticPlugin\MauticSecurityPatcheBundle\DTO\ScanFinding;
use MauticPlugin\MauticSecurityPatcheBundle\Upload\UploadInspector;

/**
 * Procura, no disco, o que um invasor deixa para trás:
 *
 * - arquivo executável (.php, .phtml, .phar...) em pastas de conteúdo: media/,
 *   themes/, translations/ e var/ (fora do cache), quando estão na raiz pública;
 * - .php na raiz pública que não seja do Mautic;
 * - .user.ini em qualquer lugar da raiz pública (auto_prepend_file faz o PHP
 *   carregar código do invasor em toda requisição) e php.ini fora de vendor/;
 * - .htaccess em pasta de conteúdo que libere execução;
 * - na pasta de logs: .php que não seja log do Mautic e log com código PHP
 *   injetado (logs gravados antes do filtro da fase 1 continuam perigosos).
 *
 * Não confere app/, plugins/, vendor/, bin/ nem config/: código legítimo vive
 * ali, e saber o que mudou exige uma lista de referência (fora desta fase).
 */
class PublicPhpScanner
{
    // index.php/autoload.php e os arquivos de desenvolvimento que vêm no pacote do Mautic.
    public const ROOT_PHP_ALLOWED = [
        'index.php', 'autoload.php', 'index_dev.php', 'upgrade.php',
        'ecs.php', 'rector.php', 'rector-older-symfony.php', 'phpstan-bootstrap.php',
    ];

    private const CONTENT_DIRS  = ['media', 'themes', 'translations', 'var'];
    // Caches compilados do Symfony e do Twig (milhares de .php legítimos).
    private const SKIPPED_DIRS  = ['var/cache', 'var/tmp/twig', 'node_modules', '.git'];
    private const LOG_NAME      = '/^(mautic_)?(prod|dev|test)(-\d{4}-\d{2}-\d{2})?\.php$/';
    private const LOG_INJECTION = ['<?php', '<?='];
    private const SELFTEST_FILE = '/^msec-selftest-[0-9a-f]{16}\.php$/';
    private const SELFTEST_AGE  = 120;

    private const WEBSERVER_CONFIG = ['.htaccess', '.htpasswd', 'web.config'];
    // Diretivas que ligam a execução ou liberam acesso: num .htaccess de pasta de conteúdo, só um invasor põe.
    private const ENABLING_DIRECTIVES = '/(AddHandler|AddType|SetHandler\s+(application|php|proxy)|php_(flag|value)\s+engine\s+on|Require\s+all\s+granted|Allow\s+from\s+all|auto_prepend|auto_append)/i';

    public function __construct(
        private CoreParametersHelper $parameters,
        private UploadInspector $inspector,
        private string $applicationDir,
        private string $logsDir,
    ) {
    }

    /**
     * @return ScanFinding[]
     */
    public function scan(?int $now = null): array
    {
        $now ??= time();
        $root     = rtrim((string) realpath($this->applicationDir), '/');
        $findings = [];

        if ('' !== $root) {
            foreach ($this->walk($root) as $relative => $file) {
                $reason = $this->classify($relative, $file, $now);

                if (null !== $reason) {
                    $findings[$file->getPathname()] = $this->finding($file->getPathname(), $reason, $file);
                }
            }
        }

        foreach ($this->scanLogs($now) as $path => $finding) {
            $findings[$path] ??= $finding;
        }

        $ignored = array_map('strval', (array) $this->parameters->get('security_scan_ignore', []));

        $findings = array_filter($findings, static function (ScanFinding $f) use ($ignored, $root): bool {
            $relative = ltrim(substr($f->path, strlen($root)), '/');

            return !in_array($relative, $ignored, true) && !in_array($f->path, $ignored, true);
        });

        ksort($findings);

        return array_values($findings);
    }

    /**
     * @return iterable<string, \SplFileInfo>
     */
    private function walk(string $root): iterable
    {
        $directory = new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS | \FilesystemIterator::CURRENT_AS_FILEINFO);
        $filter    = new \RecursiveCallbackFilterIterator($directory, function (\SplFileInfo $file) use ($root): bool {
            if ($file->isLink()) {
                return false;
            }

            if ($file->isDir()) {
                $relative = ltrim(substr($file->getPathname(), strlen($root)), '/');

                return !in_array($relative, self::SKIPPED_DIRS, true) && 'node_modules' !== $file->getFilename();
            }

            return true;
        });

        $iterator = new \RecursiveIteratorIterator($filter, \RecursiveIteratorIterator::LEAVES_ONLY, \RecursiveIteratorIterator::CATCH_GET_CHILD);

        foreach ($iterator as $file) {
            /** @var \SplFileInfo $file */
            yield ltrim(substr($file->getPathname(), strlen($root)), '/') => $file;
        }
    }

    private function classify(string $relative, \SplFileInfo $file, int $now): ?string
    {
        $name = $file->getFilename();

        // .user.ini vale em qualquer pasta (auto_prepend_file). php.ini por pasta só
        // vale em CGI; em vendor/ aparece em configuração de Docker das bibliotecas.
        if ('.user.ini' === strtolower($name) || ('php.ini' === strtolower($name) && !str_starts_with($relative, 'vendor/'))) {
            return 'configuração do PHP na raiz pública ('.$name.')';
        }

        $isWebConfig = in_array(strtolower($name), self::WEBSERVER_CONFIG, true);

        if (!str_contains($relative, '/')) {
            if ($isWebConfig) {
                return null;
            }

            if (null !== $this->inspector->inspectName($name) && !in_array(strtolower($name), self::ROOT_PHP_ALLOWED, true)) {
                return 'arquivo executável na raiz que não é do Mautic';
            }

            return null;
        }

        $area = strstr($relative, '/', true);

        if (!in_array($area, self::CONTENT_DIRS, true)) {
            return null;
        }

        // A pasta de logs tem regra própria (scanLogs).
        if ($this->isInLogsDir($file->getPathname())) {
            return null;
        }

        if (1 === preg_match(self::SELFTEST_FILE, $name) && $now - $file->getMTime() < self::SELFTEST_AGE) {
            return null;
        }

        if ($isWebConfig) {
            return $this->classifyWebConfig($file->getPathname(), $area);
        }

        $reason = $this->inspector->inspectName($name);

        return null === $reason ? null : sprintf('%s em %s/', $reason, $area);
    }

    /**
     * O Mautic distribui .htaccess com "deny from all" ou que desligam o PHP
     * (var/, media/files/, media/images/, translations/). Só é suspeito o que
     * libera execução ou acesso.
     */
    private function classifyWebConfig(string $path, string $area): ?string
    {
        $content = (string) @file_get_contents($path, false, null, 0, 65536);

        return 1 === preg_match(self::ENABLING_DIRECTIVES, $content)
            ? sprintf('configuração do servidor web que libera execução em %s/', $area)
            : null;
    }

    /**
     * O Mautic grava o próprio log em log_path e o Symfony em kernel.logs_dir:
     * as duas pastas são de log.
     *
     * @return string[]
     */
    private function logDirs(): array
    {
        $dirs = [];

        foreach ([(string) $this->parameters->get('log_path', ''), $this->logsDir] as $dir) {
            $real = '' === $dir ? false : realpath($dir);

            if (false !== $real && is_dir($real)) {
                $dirs[$real] = $real;
            }
        }

        return array_values($dirs);
    }

    /**
     * @return array<string, ScanFinding>
     */
    private function scanLogs(int $now): array
    {
        $findings = [];

        foreach ($this->logDirs() as $dir) {
            foreach (new \DirectoryIterator($dir) as $file) {
                if (!$file->isFile() || $file->isLink()) {
                    continue;
                }

                $name = $file->getFilename();
                $path = $file->getPathname();

                if (1 === preg_match(self::SELFTEST_FILE, $name) && $now - $file->getMTime() < self::SELFTEST_AGE) {
                    continue;
                }

                if (1 === preg_match(self::LOG_NAME, $name)) {
                    if (PhpTagDetector::fileContains($path, self::LOG_INJECTION)) {
                        $findings[$path] = $this->finding($path, 'log com código PHP injetado', $file);
                    }

                    continue;
                }

                if (null !== $this->inspector->inspectName($name)) {
                    $findings[$path] = $this->finding($path, 'arquivo executável na pasta de logs que não é log do Mautic', $file);
                }
            }
        }

        return $findings;
    }

    private function isInLogsDir(string $path): bool
    {
        foreach ($this->logDirs() as $dir) {
            if (str_starts_with($path, rtrim($dir, '/').'/')) {
                return true;
            }
        }

        return false;
    }

    private function finding(string $path, string $reason, \SplFileInfo $file): ScanFinding
    {
        return new ScanFinding($path, $reason, (int) $file->getMTime(), (int) $file->getSize());
    }
}

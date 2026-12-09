<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\SelfTest;

use Mautic\CoreBundle\Helper\CoreParametersHelper;
use MauticPlugin\MauticSecurityPatcheBundle\DTO\ProbeResult;
use Symfony\Contracts\HttpClient\HttpClientInterface;

/**
 * Pede ao próprio site, pela URL pública, o que nunca deveria ser servido.
 *
 * - Arquivos sensíveis (.env, .git, config/local.php): exposto só se o
 *   conteúdo bater com o do arquivo. A página 404 do Mautic não conta.
 * - Pastas graváveis pelo PHP (logs, media/files, media/images): cria um .php
 *   temporário inofensivo, pede pela URL e apaga. Se executar, o servidor roda
 *   PHP ali. No log, ser servido como texto também é exposição (logs legíveis).
 *
 * Este é o teste que teria mostrado, no primeiro dia, que o OpenLiteSpeed
 * ignorava o .htaccess do Mautic.
 */
class ExposureSelfTest
{
    public const TIMEOUT = 10;

    private const MARKER_PREFIX = 'MSEC-SELFTEST-';

    public function __construct(
        private HttpClientInterface $httpClient,
        private CoreParametersHelper $parameters,
        private string $applicationDir,
        private string $logsDir,
    ) {
    }

    public function baseUrl(): string
    {
        $url = trim((string) ($this->parameters->get('security_selftest_base_url') ?: $this->parameters->get('site_url', '')));

        return rtrim($url, '/');
    }

    /**
     * @return ProbeResult[]
     */
    public function run(): array
    {
        $base = $this->baseUrl();

        if (!in_array(parse_url($base, PHP_URL_SCHEME), ['http', 'https'], true)) {
            return [new ProbeResult('config', 'URL do site', $base, ProbeResult::ERROR, null, 'site_url (ou security_selftest_base_url) ausente ou inválido')];
        }

        $results = [];

        foreach ($this->sensitiveFiles() as $id => [$label, $path, $signature]) {
            $results[] = $this->probeFile($id, $label, $base.$path, $signature);
        }

        foreach ($this->writableDirs() as $id => [$label, $dir, $rawIsExposure]) {
            $results[] = $this->probeDir($id, $label, $base, $dir, $rawIsExposure);
        }

        return $results;
    }

    /**
     * @param ProbeResult[] $results
     */
    public static function reachedSite(array $results): bool
    {
        foreach ($results as $result) {
            if (null !== $result->httpCode) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return array<string, array{string, string, callable(string): bool}>
     */
    private function sensitiveFiles(): array
    {
        $env    = static fn (string $body): bool => !self::looksLikeHtml($body) && 1 === preg_match('/^\s*[A-Z][A-Z0-9_]*\s*=/m', $body);
        $config = static fn (string $body): bool => str_contains($body, '$parameters') || str_contains($body, "'db_password'");

        return [
            'env'            => ['.env', '/.env', $env],
            'env_local'      => ['.env.local', '/.env.local', $env],
            'env_prod_local' => ['.env.prod.local', '/.env.prod.local', $env],
            'git_head'       => ['.git/HEAD', '/.git/HEAD', static fn (string $body): bool => 1 === preg_match('#^(ref: refs/|[0-9a-f]{40}\s*$)#', $body)],
            'git_config'     => ['.git/config', '/.git/config', static fn (string $body): bool => str_contains($body, '[core]')],
            'local_php'      => ['config/local.php', '/config/local.php', $config],
            'app_local_php'  => ['app/config/local.php', '/app/config/local.php', $config],
        ];
    }

    /**
     * @return array<string, array{string, string, bool}>
     */
    private function writableDirs(): array
    {
        $logs   = (string) ($this->parameters->get('log_path') ?: $this->logsDir);
        $upload = (string) ($this->parameters->get('upload_dir') ?: $this->applicationDir.'/media/files');
        $images = (string) $this->parameters->get('image_path', 'media/images');
        $images = str_starts_with($images, '/') ? $images : $this->applicationDir.'/'.ltrim($images ?: 'media/images', '/');

        return [
            'php_logs'   => ['PHP em var/logs', $logs, true],
            'php_files'  => ['PHP em media/files', $upload, false],
            'php_images' => ['PHP em media/images', $images, false],
        ];
    }

    /**
     * @param callable(string): bool $signature
     */
    private function probeFile(string $id, string $label, string $url, callable $signature): ProbeResult
    {
        $response = $this->fetch($url);

        if (is_string($response)) {
            return new ProbeResult($id, $label, $url, ProbeResult::ERROR, null, $response);
        }

        [$code, $body] = $response;

        if (200 === $code && $signature($body)) {
            return new ProbeResult($id, $label, $url, ProbeResult::EXPOSED, $code, 'conteúdo do arquivo foi servido');
        }

        return new ProbeResult($id, $label, $url, ProbeResult::OK, $code);
    }

    private function probeDir(string $id, string $label, string $base, string $dir, bool $rawIsExposure): ProbeResult
    {
        $relative = $this->publicPath($dir);

        if (null === $relative) {
            return new ProbeResult($id, $label, '', ProbeResult::SKIPPED, null, 'pasta fora da raiz pública');
        }

        $token = bin2hex(random_bytes(8));
        $name  = 'msec-selftest-'.$token.'.php';
        $file  = rtrim($dir, '/').'/'.$name;
        $url   = $base.$relative.'/'.$name;

        // Concatenação: o marcador completo só aparece na resposta se o PHP executar.
        if (false === @file_put_contents($file, "<?php echo '".self::MARKER_PREFIX."'.'".$token."';\n")) {
            return new ProbeResult($id, $label, $url, ProbeResult::SKIPPED, null, 'sem permissão para criar o arquivo de teste');
        }

        try {
            $response = $this->fetch($url);
        } finally {
            @unlink($file);
        }

        if (is_string($response)) {
            return new ProbeResult($id, $label, $url, ProbeResult::ERROR, null, $response);
        }

        [$code, $body] = $response;

        if (200 === $code && str_contains($body, self::MARKER_PREFIX.$token)) {
            return new ProbeResult($id, $label, $url, ProbeResult::EXPOSED, $code, 'o servidor executa PHP nesta pasta');
        }

        if (200 === $code && str_contains($body, self::MARKER_PREFIX) && $rawIsExposure) {
            return new ProbeResult($id, $label, $url, ProbeResult::EXPOSED, $code, 'arquivos desta pasta são servidos como texto (logs legíveis)');
        }

        return new ProbeResult($id, $label, $url, ProbeResult::OK, $code);
    }

    /**
     * Caminho da pasta na URL, ou null se ela não estiver dentro da raiz
     * pública (aí o servidor web não tem como servi-la).
     */
    private function publicPath(string $dir): ?string
    {
        $root = realpath($this->applicationDir);
        $real = realpath($dir);

        if (false === $root || false === $real || !str_starts_with($real.'/', rtrim($root, '/').'/')) {
            return null;
        }

        $relative = trim(substr($real, strlen(rtrim($root, '/'))), '/');

        return '' === $relative ? '' : '/'.implode('/', array_map('rawurlencode', explode('/', $relative)));
    }

    /**
     * @return array{int, string}|string código e corpo, ou a mensagem de erro
     */
    private function fetch(string $url): array|string
    {
        $options = [
            'timeout'       => self::TIMEOUT,
            'max_duration'  => self::TIMEOUT,
            'max_redirects' => 0,
            'headers'       => ['User-Agent' => 'MauticSecurityPatche-SelfTest'],
        ];

        $resolveIp = trim((string) $this->parameters->get('security_selftest_resolve_ip', ''));
        $host      = parse_url($url, PHP_URL_HOST);

        if ('' !== $resolveIp && is_string($host)) {
            $options['resolve'] = [$host => $resolveIp];
        }

        try {
            $response = $this->httpClient->request('GET', $url, $options);
            $code     = $response->getStatusCode();
            $body     = 200 === $code ? substr($response->getContent(false), 0, 65536) : '';

            return [$code, $body];
        } catch (\Throwable $e) {
            return $e->getMessage();
        }
    }

    private static function looksLikeHtml(string $body): bool
    {
        $start = strtolower(ltrim(substr($body, 0, 512)));

        return str_starts_with($start, '<!doctype') || str_starts_with($start, '<html') || str_contains($start, '<head');
    }
}

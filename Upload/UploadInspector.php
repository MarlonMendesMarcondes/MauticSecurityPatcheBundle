<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Upload;

/**
 * Decide se um arquivo enviado pode ser aceito.
 *
 * Recusa:
 * - nome com extensão executável em qualquer parte ("x.php", "x.php.jpg",
 *   "x.PhP"), porque alguns servidores executam pelo primeiro sufixo;
 * - arquivos de configuração do servidor (".htaccess", ".user.ini");
 * - conteúdo com "<?php", mesmo com extensão de imagem (arquivo poliglota).
 *
 * "<?=" e "<?" sozinhos não são procurados no conteúdo: aparecem por acaso em
 * imagens e em todo SVG/XML ("<?xml"). Sem extensão executável, o servidor não
 * roda esse arquivo como PHP; a extensão é a barreira principal.
 */
final class UploadInspector
{
    public const BLOCKED_EXTENSIONS = [
        'php', 'php2', 'php3', 'php4', 'php5', 'php6', 'php7', 'php8',
        'phtml', 'pht', 'phar', 'phps', 'pgif', 'inc', 'hphp',
        'cgi', 'pl', 'py', 'sh', 'asp', 'aspx', 'jsp', 'shtml',
    ];

    public const BLOCKED_NAMES = ['.htaccess', '.htpasswd', '.user.ini', 'php.ini', 'web.config'];

    private const PHP_TAG     = '<?php';
    private const CHUNK_BYTES = 1048576;

    /**
     * @return string|null motivo da recusa, ou null se o arquivo pode seguir
     */
    public function inspect(string $originalName, ?string $path): ?string
    {
        $reason = $this->inspectName($originalName);

        if (null !== $reason) {
            return $reason;
        }

        if (null !== $path && '' !== $path && is_file($path) && $this->containsPhpTag($path)) {
            return 'conteúdo com código PHP';
        }

        return null;
    }

    public function inspectName(string $originalName): ?string
    {
        $name = strtolower(trim(basename(str_replace('\\', '/', $originalName))));
        // Remove o que o sistema de arquivos ignora no fim ("x.php.", "x.php ").
        $name = rtrim($name, ". \t\0");

        if (in_array($name, self::BLOCKED_NAMES, true)) {
            return sprintf('nome de arquivo de configuração do servidor (%s)', $name);
        }

        $parts = explode('.', $name);
        array_shift($parts);

        foreach ($parts as $part) {
            if (in_array($part, self::BLOCKED_EXTENSIONS, true)) {
                return sprintf('extensão executável (.%s)', $part);
            }
        }

        return null;
    }

    /**
     * Lê o arquivo em blocos, com sobreposição para não perder a tag partida
     * entre dois blocos.
     */
    private function containsPhpTag(string $path): bool
    {
        $handle = @fopen($path, 'rb');

        if (false === $handle) {
            return false;
        }

        $overlap = strlen(self::PHP_TAG) - 1;
        $tail    = '';

        try {
            while (!feof($handle)) {
                $chunk = fread($handle, self::CHUNK_BYTES);

                if (false === $chunk || '' === $chunk) {
                    break;
                }

                if (false !== stripos($tail.$chunk, self::PHP_TAG)) {
                    return true;
                }

                $tail = substr($chunk, -$overlap);
            }
        } finally {
            fclose($handle);
        }

        return false;
    }
}

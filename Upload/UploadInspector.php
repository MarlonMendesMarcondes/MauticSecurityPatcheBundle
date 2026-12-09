<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Upload;

use MauticPlugin\MauticSecurityPatcheBundle\Scan\PhpTagDetector;

/**
 * Decide se um arquivo enviado pode ser aceito.
 *
 * Recusa:
 * - nome com extensão executável no fim ("x.php", "x.PhP", "x.sh") ou com
 *   extensão da família PHP no meio ("x.php.jpg"), porque o Apache com
 *   AddHandler executa pelo sufixo do meio. No meio, só a família PHP conta:
 *   "elfinder.pl.js" (polonês) e "relatorio.inc.pdf" são nomes legítimos;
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

    // Sufixos que, no meio do nome, ainda fazem o Apache executar o arquivo como PHP.
    public const PHP_FAMILY = [
        'php', 'php2', 'php3', 'php4', 'php5', 'php6', 'php7', 'php8',
        'phtml', 'pht', 'phar', 'phps', 'pgif', 'hphp',
    ];

    public const BLOCKED_NAMES = ['.htaccess', '.htpasswd', '.user.ini', 'php.ini', 'web.config'];

    private const PHP_TAG = '<?php';

    /**
     * @return string|null motivo da recusa, ou null se o arquivo pode seguir
     */
    public function inspect(string $originalName, ?string $path): ?string
    {
        $reason = $this->inspectName($originalName);

        if (null !== $reason) {
            return $reason;
        }

        if (null !== $path && '' !== $path && is_file($path) && PhpTagDetector::fileContains($path, [self::PHP_TAG])) {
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

        if ([] === $parts) {
            return null;
        }

        $last = array_pop($parts);

        if (in_array($last, self::BLOCKED_EXTENSIONS, true)) {
            return sprintf('extensão executável (.%s)', $last);
        }

        foreach ($parts as $part) {
            if (in_array($part, self::PHP_FAMILY, true)) {
                return sprintf('extensão executável (.%s)', $part);
            }
        }

        return null;
    }
}

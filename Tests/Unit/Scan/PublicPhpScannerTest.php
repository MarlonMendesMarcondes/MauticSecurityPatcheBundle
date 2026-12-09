<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Tests\Unit\Scan;

use Mautic\CoreBundle\Helper\CoreParametersHelper;
use MauticPlugin\MauticSecurityPatcheBundle\DTO\ScanFinding;
use MauticPlugin\MauticSecurityPatcheBundle\Scan\PublicPhpScanner;
use MauticPlugin\MauticSecurityPatcheBundle\Upload\UploadInspector;
use PHPUnit\Framework\TestCase;

class PublicPhpScannerTest extends TestCase
{
    private const MAUTIC_IMAGES_HTACCESS = "<IfModule mod_php5.c>\n  php_flag engine Off\n</IfModule>\nRemoveHandler .php .phtml\nSetHandler None\nSetHandler default-handler\n";

    private string $root;

    /**
     * @var array<string, mixed>
     */
    private array $config = [];

    protected function setUp(): void
    {
        $this->root = sys_get_temp_dir().'/msec-scan-'.bin2hex(random_bytes(4));

        // Instalação limpa do Mautic: nada disto pode ser apontado.
        $this->put('index.php', '<?php require "app/bootstrap.php";');
        $this->put('autoload.php', '<?php');
        $this->put('.htaccess', 'RewriteEngine On');
        $this->put('app/bundles/CoreBundle/Controller/X.php', '<?php');
        $this->put('plugins/DialogHSMBundle/Config/config.php', '<?php');
        $this->put('vendor/symfony/x.php', '<?php');
        $this->put('var/cache/prod/Container.php', '<?php');
        $this->put('media/images/banner.png', 'PNG');
        $this->put('media/images/.htaccess', self::MAUTIC_IMAGES_HTACCESS);
        $this->put('translations/.htaccess', 'deny from all');
        $this->put('themes/blank/html/base.html.twig', '{{ x }}');
        $this->put('var/logs/prod-2026-12-07.php', "[2026-12-07] app.ERROR: falha comum\n");
        // Encontrados numa instalação real do Mautic (falsos positivos da primeira versão).
        $this->put('var/tmp/twig/ab/abcdef.php', '<?php class __TwigTemplate_x {}');
        $this->put('ecs.php', '<?php');
        $this->put('phpstan-bootstrap.php', '<?php');
        $this->put('rector-older-symfony.php', '<?php');
        $this->put('var/.htaccess', 'deny from all');
        $this->put('media/files/.htaccess', 'deny from all');
        $this->put('vendor/knplabs/gaufrette/docker/php/php.ini', 'memory_limit=1G');
    }

    protected function tearDown(): void
    {
        exec('rm -rf '.escapeshellarg($this->root));
    }

    private function put(string $relative, string $content, ?int $mtime = null): void
    {
        $path = $this->root.'/'.$relative;
        @mkdir(dirname($path), 0777, true);
        file_put_contents($path, $content);

        if (null !== $mtime) {
            touch($path, $mtime);
        }
    }

    /**
     * @return array<string, string> caminho relativo => motivo
     */
    private function scan(?string $logsDir = null): array
    {
        $parameters = $this->createMock(CoreParametersHelper::class);
        $parameters->method('get')->willReturnCallback(fn (string $name, $default = null) => $this->config[$name] ?? $default);

        $scanner = new PublicPhpScanner($parameters, new UploadInspector(), $this->root, $logsDir ?? $this->root.'/var/logs');
        $root    = (string) realpath($this->root);
        $result  = [];

        foreach ($scanner->scan() as $finding) {
            $this->assertInstanceOf(ScanFinding::class, $finding);
            $result[ltrim(str_replace($root, '', $finding->path), '/')] = $finding->reason;
        }

        return $result;
    }

    public function testInstalacaoLimpaNaoTemAchado(): void
    {
        $this->assertSame([], $this->scan());
    }

    public function testArtefatosDoInvasorSaoEncontrados(): void
    {
        $this->put('zz_probe.php', '<?php system($_GET["c"]);');
        $this->put('media/files/fwd.php', '<?php');
        $this->put('media/images/shell.php.jpg', 'x');
        $this->put('media/x.phtml', 'x');
        $this->put('themes/blank/x.php', '<?php');
        $this->put('var/tmp/x.php', '<?php');
        $this->put('app/config/.user.ini', 'auto_prepend_file=/tmp/x.php');
        $this->put('media/php.ini', 'auto_prepend_file=/tmp/x.php');

        $found = $this->scan();

        $this->assertSame(
            ['app/config/.user.ini', 'media/files/fwd.php', 'media/images/shell.php.jpg', 'media/php.ini', 'media/x.phtml', 'themes/blank/x.php', 'var/tmp/x.php', 'zz_probe.php'],
            array_keys($found)
        );
        $this->assertStringContainsString('raiz', $found['zz_probe.php']);
        $this->assertStringContainsString('media/', $found['media/files/fwd.php']);
    }

    public function testHtaccessQueLiberaPhpEhEncontrado(): void
    {
        $this->put('media/files/.htaccess', "AddHandler application/x-httpd-php .jpg\n");
        $this->put('media/images/.htaccess', "<FilesMatch \"\\.php$\">\n  Require all granted\n</FilesMatch>\n");

        $found = $this->scan();

        $this->assertStringContainsString('libera execução', $found['media/files/.htaccess']);
        $this->assertStringContainsString('libera execução', $found['media/images/.htaccess']);
    }

    public function testLogEnvenenadoEPhpEstranhoNaPastaDeLogs(): void
    {
        $this->put('var/logs/mautic_prod-2026-12-08.php', "[2026-12-08] mautic.CRITICAL: The string <?php system(\$_GET['c']); ?> is not a serialized array\n");
        $this->put('var/logs/mautic_prod-2026-12-09.php', "[2026-12-09] mautic.CRITICAL: The string &lt;?php system(); ?> is not a serialized array\n");
        $this->put('var/logs/zz.php', '<?php');

        $found = $this->scan();

        $this->assertSame('log com código PHP injetado', $found['var/logs/mautic_prod-2026-12-08.php']);
        $this->assertArrayNotHasKey('var/logs/mautic_prod-2026-12-09.php', $found, 'log neutralizado pela fase 1 não é achado');
        $this->assertStringContainsString('não é log do Mautic', $found['var/logs/zz.php']);
    }

    public function testLogsForaDaRaizPublicaTambemSaoConferidos(): void
    {
        unlink($this->root.'/var/logs/prod-2026-12-07.php');
        $outside = sys_get_temp_dir().'/msec-scan-logs-'.bin2hex(random_bytes(4));
        mkdir($outside);
        file_put_contents($outside.'/prod-2026-12-08.php', "x <?= `id` ?>\n");

        $found = $this->scan($outside);
        exec('rm -rf '.escapeshellarg($outside));

        $this->assertCount(1, $found);
        $this->assertSame(['log com código PHP injetado'], array_values($found));
    }

    public function testLogPathEKernelLogsDirDiferentesSaoAmbosPastasDeLog(): void
    {
        $this->put('var/symfony-logs/prod-2026-12-08.php', "[2026-12-08] app.ERROR: falha comum\n");
        $this->put('var/symfony-logs/mautic_prod-2026-12-08.php', "x <?php system('id'); ?>\n");
        $this->config['log_path'] = $this->root.'/var/logs';

        $found = $this->scan($this->root.'/var/symfony-logs');

        $this->assertSame(['var/symfony-logs/mautic_prod-2026-12-08.php' => 'log com código PHP injetado'], $found);
    }

    public function testArquivoDoAutotesteSoEhIgnoradoSeForRecente(): void
    {
        $this->put('media/files/msec-selftest-0123456789abcdef.php', '<?php', time());
        $this->put('media/images/msec-selftest-fedcba9876543210.php', '<?php', time() - 3600);

        $this->assertSame(['media/images/msec-selftest-fedcba9876543210.php'], array_keys($this->scan()));
    }

    public function testCaminhoIgnoradoNaConfiguracaoNaoEhApontado(): void
    {
        $this->put('media/files/legado.php', '<?php');
        $this->config['security_scan_ignore'] = ['media/files/legado.php'];

        $this->assertSame([], $this->scan());
    }
}

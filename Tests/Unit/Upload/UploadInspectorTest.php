<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Tests\Unit\Upload;

use MauticPlugin\MauticSecurityPatcheBundle\Upload\UploadInspector;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class UploadInspectorTest extends TestCase
{
    /**
     * @var string[]
     */
    private array $tempFiles = [];

    protected function tearDown(): void
    {
        foreach ($this->tempFiles as $file) {
            @unlink($file);
        }
    }

    private function tempFile(string $content): string
    {
        $path              = (string) tempnam(sys_get_temp_dir(), 'msec');
        $this->tempFiles[] = $path;
        file_put_contents($path, $content);

        return $path;
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function nomesRecusados(): iterable
    {
        yield 'php'                 => ['shell.php'];
        yield 'maiúsculas'          => ['Shell.PhP'];
        yield 'phtml'               => ['x.phtml'];
        yield 'phar'                => ['x.phar'];
        yield 'php7'                => ['x.php7'];
        yield 'extensão dupla'      => ['foto.php.jpg'];
        yield 'phtml no meio'       => ['foto.phtml.png'];
        yield 'ponto no fim'        => ['shell.php.'];
        yield 'espaço no fim'       => ['shell.php '];
        yield 'caminho no nome'     => ['../../media/files/x.php'];
        yield 'caminho windows'     => ['..\\x.php'];
        yield 'htaccess'            => ['.htaccess'];
        yield 'user.ini'            => ['.user.ini'];
        yield 'script de shell'     => ['run.sh'];
    }

    #[DataProvider('nomesRecusados')]
    public function testNomeComExtensaoExecutavelEhRecusado(string $name): void
    {
        $this->assertNotNull((new UploadInspector())->inspect($name, null));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function nomesAceitos(): iterable
    {
        yield 'imagem'               => ['banner.png'];
        yield 'pdf'                  => ['edital.pdf'];
        yield 'planilha'             => ['contatos.csv'];
        yield 'nome com php no meio' => ['phpfoto.jpg'];
        yield 'svg'                  => ['logo.svg'];
        yield 'tema zip'             => ['tema.zip'];
        yield 'tradução polonesa'    => ['elfinder.pl.js'];
        yield 'inc no meio'          => ['relatorio.inc.pdf'];
        yield 'sh no meio'           => ['backup.sh.txt'];
    }

    #[DataProvider('nomesAceitos')]
    public function testNomeComumEhAceito(string $name): void
    {
        $this->assertNull((new UploadInspector())->inspect($name, null));
    }

    public function testImagemComCodigoPhpEhRecusada(): void
    {
        $path = $this->tempFile("GIF89a\x01\x00\x01\x00<?PHP system(\$_GET['c']); ?>");

        $this->assertSame('conteúdo com código PHP', (new UploadInspector())->inspect('foto.gif', $path));
    }

    public function testTagPartidaEntreBlocosEhEncontrada(): void
    {
        $path = $this->tempFile(str_repeat('A', 1048576 - 2).'<?php echo 1;');

        $this->assertNotNull((new UploadInspector())->inspect('arquivo.txt', $path));
    }

    public function testSvgComCabecalhoXmlEhAceito(): void
    {
        $path = $this->tempFile('<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"></svg>');

        $this->assertNull((new UploadInspector())->inspect('logo.svg', $path));
    }

    public function testImagemComumEhAceita(): void
    {
        $path = $this->tempFile("\x89PNG\r\n\x1a\n".random_bytes(4096));

        $this->assertNull((new UploadInspector())->inspect('banner.png', $path));
    }
}

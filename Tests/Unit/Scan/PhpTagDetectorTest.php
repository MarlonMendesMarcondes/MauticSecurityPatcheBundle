<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Tests\Unit\Scan;

use MauticPlugin\MauticSecurityPatcheBundle\Scan\PhpTagDetector;
use PHPUnit\Framework\TestCase;

class PhpTagDetectorTest extends TestCase
{
    public function testTagPartidaEntreBlocosEOutraAgulha(): void
    {
        $path = (string) tempnam(sys_get_temp_dir(), 'msec');
        file_put_contents($path, str_repeat('A', 1048576 - 1).'<?= 1 ?>');

        $this->assertTrue(PhpTagDetector::fileContains($path, ['<?php', '<?=']));
        $this->assertFalse(PhpTagDetector::fileContains($path, ['<?php']));
        unlink($path);
    }

    public function testArquivoInexistenteNaoQuebra(): void
    {
        $this->assertFalse(PhpTagDetector::fileContains('/nao/existe', ['<?php']));
    }
}

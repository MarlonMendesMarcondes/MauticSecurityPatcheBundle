<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Tests\Unit\Alert;

use MauticPlugin\MauticSecurityPatcheBundle\Alert\AlertThrottle;
use PHPUnit\Framework\TestCase;

class AlertThrottleTest extends TestCase
{
    private string $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir().'/msec-throttle-'.bin2hex(random_bytes(4));
    }

    protected function tearDown(): void
    {
        @unlink($this->dir.'/alerts-sent.json');
        @rmdir($this->dir);
    }

    public function testMesmoAlertaDentroDaJanelaEhAgrupado(): void
    {
        $throttle = new AlertThrottle($this->dir);

        $this->assertTrue($throttle->acquire('upload|1.2.3.4', 3600, 1000));
        $this->assertFalse($throttle->acquire('upload|1.2.3.4', 3600, 1000 + 3599));
        $this->assertTrue($throttle->acquire('upload|1.2.3.4', 3600, 1000 + 3600));
    }

    public function testChavesDiferentesSaoIndependentes(): void
    {
        $throttle = new AlertThrottle($this->dir);

        $this->assertTrue($throttle->acquire('upload|1.2.3.4', 3600, 1000));
        $this->assertTrue($throttle->acquire('upload|5.6.7.8', 3600, 1000));
    }

    public function testEstadoSobreviveANovaInstancia(): void
    {
        (new AlertThrottle($this->dir))->acquire('k', 3600, 1000);

        $this->assertFalse((new AlertThrottle($this->dir))->acquire('k', 3600, 1001));
    }

    public function testJanelaZeroNaoAgrupa(): void
    {
        $throttle = new AlertThrottle($this->dir);

        $this->assertTrue($throttle->acquire('k', 0, 1000));
        $this->assertTrue($throttle->acquire('k', 0, 1000));
    }

    public function testSemOndeGravarAlertaMesmoAssim(): void
    {
        $file = (string) tempnam(sys_get_temp_dir(), 'msec');
        // Um arquivo no lugar do diretório: não dá para criar o estado.
        $throttle = new AlertThrottle($file.'/sub');

        $this->assertTrue($throttle->acquire('k', 3600, 1000));
        $this->assertTrue($throttle->acquire('k', 3600, 1000));
        @unlink($file);
    }
}

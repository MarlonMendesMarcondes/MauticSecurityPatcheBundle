<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Tests\Unit\Session;

use MauticPlugin\MauticSecurityPatcheBundle\Session\SessionBindingStore;
use PHPUnit\Framework\TestCase;

class SessionBindingStoreTest extends TestCase
{
    private string $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir().'/msec-sess-'.bin2hex(random_bytes(4));
    }

    protected function tearDown(): void
    {
        exec('rm -rf '.escapeshellarg($this->dir));
    }

    public function testVinculaLeEEsquece(): void
    {
        $store = new SessionBindingStore($this->dir);

        $this->assertNull($store->userIdFor('abc'));
        $store->bind('abc', 13);
        $this->assertSame(13, $store->userIdFor('abc'));
        $store->forget('abc');
        $this->assertNull($store->userIdFor('abc'));
    }

    public function testIdDaSessaoNaoFicaGravado(): void
    {
        (new SessionBindingStore($this->dir))->bind('id-secreto-da-sessao', 1);

        $files = (array) glob($this->dir.'/*');
        $this->assertCount(1, $files);
        $this->assertStringNotContainsString('id-secreto-da-sessao', (string) $files[0]);
        $this->assertSame('0600', substr(sprintf('%o', fileperms((string) $files[0])), -4));
    }

    public function testConteudoAdulteradoNaoValeComoVinculo(): void
    {
        $store = new SessionBindingStore($this->dir);
        $store->bind('abc', 13);
        file_put_contents((string) glob($this->dir.'/*')[0], '1; DROP');

        $this->assertNull($store->userIdFor('abc'));
    }

    public function testColetaApagaSoVinculosAntigos(): void
    {
        $store = new SessionBindingStore($this->dir);
        $store->bind('velha', 1, 1000);
        $store->bind('nova', 2, 1000 + 7 * 86400);

        $this->assertSame(1, $store->collectGarbage(86400, 1000 + 7 * 86400));
        $this->assertNull($store->userIdFor('velha'));
        $this->assertSame(2, $store->userIdFor('nova'));
    }
}

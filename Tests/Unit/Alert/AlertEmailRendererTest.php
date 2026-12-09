<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Tests\Unit\Alert;

use Mautic\CoreBundle\Helper\CoreParametersHelper;
use MauticPlugin\MauticSecurityPatcheBundle\Alert\AlertEmailRenderer;
use MauticPlugin\MauticSecurityPatcheBundle\DTO\SecurityAlert;
use PHPUnit\Framework\TestCase;

class AlertEmailRendererTest extends TestCase
{
    /**
     * @param array<string, mixed> $config
     */
    private function renderer(array $config = []): AlertEmailRenderer
    {
        $config += ['site_url' => 'https://cs.exemplo.com.br', 'default_timezone' => 'America/Sao_Paulo'];
        $parameters = $this->createMock(CoreParametersHelper::class);
        $parameters->method('get')->willReturnCallback(fn (string $name, $default = null) => $config[$name] ?? $default);

        return new AlertEmailRenderer($parameters);
    }

    private function alert(string $type = 'upload_blocked', string $severity = SecurityAlert::SEVERITY_CRITICAL): SecurityAlert
    {
        return new SecurityAlert($type, 'Upload "recusado"', ['arquivo' => '<script>x</script>.php', 'rota' => '/s/upload?a=1&b=2'], $severity);
    }

    public function testHoraLocalNoFusoDaInstancia(): void
    {
        $when = new \DateTimeImmutable('2026-12-09T02:25:20Z');

        $this->assertSame('08/12/2026 às 23:25:20 (America/Sao_Paulo)', $this->renderer()->localTime($when));
    }

    public function testFusoInvalidoCaiParaUtc(): void
    {
        $when = new \DateTimeImmutable('2026-12-09T02:25:20Z');

        $this->assertSame('09/12/2026 às 02:25:20 (UTC)', $this->renderer(['default_timezone' => 'Lua/Crateras'])->localTime($when));
    }

    public function testHtmlEscapaDadosDoAtacante(): void
    {
        $html = $this->renderer()->html($this->alert(), 'rodapé');

        $this->assertStringNotContainsString('<script>', $html);
        $this->assertStringContainsString('&lt;script&gt;x&lt;/script&gt;.php', $html);
        $this->assertStringContainsString('/s/upload?a=1&amp;b=2', $html);
        $this->assertStringContainsString('Upload &quot;recusado&quot;', $html);
    }

    public function testLinkDaInstanciaFicaSoNoBotao(): void
    {
        $html = $this->renderer()->html($this->alert(), 'rodapé');

        $this->assertSame(1, substr_count($html, 'https://cs.exemplo.com.br'));
        $this->assertMatchesRegularExpression('#<a href="https://cs\.exemplo\.com\.br"[^>]*>Abrir o Mautic</a>#', $html);
        $this->assertStringContainsString('cs.exemplo.com.br</td>', $html);
    }

    public function testSemSiteUrlValidoNaoTemBotao(): void
    {
        $this->assertStringNotContainsString('Abrir o Mautic', $this->renderer(['site_url' => 'javascript:alert(1)'])->html($this->alert(), 'rodapé'));
    }

    public function testSeveridadeEOrientacaoPorTipo(): void
    {
        $critico = $this->renderer()->html($this->alert(), 'rodapé');
        $this->assertStringContainsString('Crítico', $critico);
        $this->assertStringContainsString('O que fazer', $critico);

        $aviso = $this->renderer()->text($this->alert('desconhecido', SecurityAlert::SEVERITY_WARNING), 'rodapé');
        $this->assertStringContainsString('Severidade: Atenção', $aviso);
        $this->assertStringNotContainsString('O que fazer', $aviso);
    }

    public function testAssuntoComSeveridadeEHost(): void
    {
        $this->assertSame('[Segurança · Atenção] Upload "recusado" — cs.exemplo.com.br', $this->renderer()->subject($this->alert('test', SecurityAlert::SEVERITY_WARNING)));
    }
}

<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Tests\Unit\SelfTest;

use Mautic\CoreBundle\Helper\CoreParametersHelper;
use MauticPlugin\MauticSecurityPatcheBundle\DTO\ProbeResult;
use MauticPlugin\MauticSecurityPatcheBundle\SelfTest\ExposureSelfTest;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;

/**
 * O "servidor web" é simulado pelo MockHttpClient, que lê o disco do teste:
 * - mode "seguro": 404 para tudo (o comportamento certo);
 * - mode "vulneravel": serve .env/.git e executa PHP em qualquer pasta;
 * - mode "texto": devolve o .php cru, sem executar.
 */
class ExposureSelfTestTest extends TestCase
{
    private string $root;
    private string $mode = 'seguro';

    /**
     * @var array<string, mixed>
     */
    private array $config = ['site_url' => 'https://mkt.exemplo.com.br/'];

    /**
     * @var array<int, array{url: string, options: array<string, mixed>}>
     */
    private array $requests = [];

    protected function setUp(): void
    {
        $this->root = sys_get_temp_dir().'/msec-root-'.bin2hex(random_bytes(4));
        foreach (['media/files', 'media/images', 'var/logs'] as $dir) {
            mkdir($this->root.'/'.$dir, 0777, true);
        }
        file_put_contents($this->root.'/.env.local', "APP_SECRET=abc\nMAUTIC_DB_PASSWORD=x\n");
    }

    protected function tearDown(): void
    {
        exec('rm -rf '.escapeshellarg($this->root));
    }

    private function selfTest(?string $logsDir = null): ExposureSelfTest
    {
        $parameters = $this->createMock(CoreParametersHelper::class);
        $parameters->method('get')->willReturnCallback(fn (string $name, $default = null) => $this->config[$name] ?? $default);

        $http = new MockHttpClient(function (string $method, string $url, array $options): MockResponse {
            $this->requests[] = ['url' => $url, 'options' => $options];
            $file             = $this->root.urldecode((string) parse_url($url, PHP_URL_PATH));

            if ('seguro' === $this->mode || !is_file($file)) {
                return new MockResponse('<!DOCTYPE html><html><head></head>Página não encontrada</html>', ['http_code' => 'seguro' === $this->mode ? 404 : 200]);
            }

            $source = (string) file_get_contents($file);

            if ('vulneravel' === $this->mode && str_ends_with($file, '.php')) {
                preg_match_all("/'([^']*)'/", $source, $m);

                return new MockResponse(implode('', $m[1]), ['http_code' => 200]);
            }

            return new MockResponse($source, ['http_code' => 200]);
        });

        return new ExposureSelfTest($http, $parameters, $this->root, $logsDir ?? $this->root.'/var/logs');
    }

    /**
     * @param ProbeResult[] $results
     *
     * @return array<string, string>
     */
    private function statusById(array $results): array
    {
        $map = [];
        foreach ($results as $r) {
            $map[$r->id] = $r->status;
        }

        return $map;
    }

    public function testServidorSeguroNaoTemExposicao(): void
    {
        $results = $this->selfTest()->run();

        $this->assertSame([], array_filter($results, fn (ProbeResult $r) => $r->isExposed()));
        $this->assertTrue(ExposureSelfTest::reachedSite($results));
    }

    public function testServidorVulneravelMostraEnvEPhpExecutando(): void
    {
        $this->mode = 'vulneravel';

        $status = $this->statusById($this->selfTest()->run());

        $this->assertSame(ProbeResult::EXPOSED, $status['env_local']);
        $this->assertSame(ProbeResult::OK, $status['env'], 'a página 404 com 200 não pode contar como .env exposto');
        $this->assertSame(ProbeResult::EXPOSED, $status['php_logs']);
        $this->assertSame(ProbeResult::EXPOSED, $status['php_files']);
        $this->assertSame(ProbeResult::EXPOSED, $status['php_images']);
    }

    public function testLogServidoComoTextoEhExposicaoMasMediaNao(): void
    {
        $this->mode = 'texto';

        $status = $this->statusById($this->selfTest()->run());

        $this->assertSame(ProbeResult::EXPOSED, $status['php_logs']);
        $this->assertSame(ProbeResult::OK, $status['php_files']);
    }

    public function testArquivoDeTesteEhApagado(): void
    {
        $this->mode = 'vulneravel';
        $this->selfTest()->run();

        $this->assertSame([], glob($this->root.'/{media/files,media/images,var/logs}/msec-selftest-*', GLOB_BRACE));
    }

    public function testLogForaDaRaizPublicaEhIgnorado(): void
    {
        $outside = sys_get_temp_dir().'/msec-logs-'.bin2hex(random_bytes(4));
        mkdir($outside);

        $results = $this->statusById($this->selfTest($outside)->run());
        rmdir($outside);

        $this->assertSame(ProbeResult::SKIPPED, $results['php_logs']);
    }

    public function testUrlBaseEResolveConfiguraveis(): void
    {
        $this->config['security_selftest_base_url']   = 'http://localhost';
        $this->config['security_selftest_resolve_ip'] = '127.0.0.1';

        $this->selfTest()->run();

        $this->assertStringStartsWith('http://localhost/', $this->requests[0]['url']);
        $this->assertSame(['localhost' => '127.0.0.1'], $this->requests[0]['options']['resolve']);
        $this->assertSame(0, $this->requests[0]['options']['max_redirects']);
    }

    public function testSemSiteUrlDevolveErroDeConfiguracao(): void
    {
        $this->config = [];

        $results = $this->selfTest()->run();

        $this->assertSame(ProbeResult::ERROR, $results[0]->status);
        $this->assertFalse(ExposureSelfTest::reachedSite($results));
    }
}

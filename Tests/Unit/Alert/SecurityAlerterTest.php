<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Tests\Unit\Alert;

use Mautic\CoreBundle\Helper\CoreParametersHelper;
use Mautic\CoreBundle\Model\NotificationModel;
use Mautic\UserBundle\Entity\User;
use MauticPlugin\MauticSecurityPatcheBundle\Alert\AdminRecipients;
use MauticPlugin\MauticSecurityPatcheBundle\Alert\AlertThrottle;
use MauticPlugin\MauticSecurityPatcheBundle\Alert\SecurityAlerter;
use MauticPlugin\MauticSecurityPatcheBundle\DTO\SecurityAlert;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;

class SecurityAlerterTest extends TestCase
{
    /**
     * @var array<string, mixed>
     */
    private array $config = [
        'site_url'                        => 'https://mkt.exemplo.com.br',
        'security_alert_webhook_url'      => 'https://n8n.exemplo.com.br/webhook/alerta',
        'security_alert_webhook_token'    => 'tok3n',
        'security_alert_throttle_minutes' => 360,
        'security_alert_notify_admins'    => true,
    ];

    /**
     * @var NotificationModel&MockObject
     */
    private NotificationModel $notifications;

    /**
     * @var AlertThrottle&MockObject
     */
    private AlertThrottle $throttle;

    /**
     * @var array<int, array{method: string, url: string, options: array<string, mixed>}>
     */
    private array $requests = [];

    protected function setUp(): void
    {
        $this->notifications = $this->createMock(NotificationModel::class);
        $this->throttle      = $this->createMock(AlertThrottle::class);
        $this->throttle->method('acquire')->willReturn(true);
    }

    private function alerter(?MockResponse $response = null, int $admins = 2): SecurityAlerter
    {
        $parameters = $this->createMock(CoreParametersHelper::class);
        $parameters->method('get')->willReturnCallback(fn (string $name, $default = null) => $this->config[$name] ?? $default);

        $recipients = $this->createMock(AdminRecipients::class);
        $recipients->method('findActiveAdmins')->willReturn(array_map(fn () => new User(), range(1, $admins)));

        $http = new MockHttpClient(function (string $method, string $url, array $options) use ($response) {
            $this->requests[] = ['method' => $method, 'url' => $url, 'options' => $options];

            return $response ?? new MockResponse('ok', ['http_code' => 200]);
        });

        return new SecurityAlerter($parameters, $this->notifications, $recipients, $http, $this->throttle, $this->createMock(LoggerInterface::class), '0.3.0');
    }

    private function alert(): SecurityAlert
    {
        return new SecurityAlert('upload_blocked', 'Upload recusado', ['arquivo' => '<img src=x onerror=alert(1)>.php', 'ip' => '1.2.3.4'], SecurityAlert::SEVERITY_CRITICAL, '1.2.3.4');
    }

    public function testNotificaCadaAdminEEnviaWebhook(): void
    {
        $this->notifications->expects($this->exactly(2))->method('addNotification');

        $result = $this->alerter()->alert($this->alert());

        $this->assertSame(['sent' => true, 'admins' => 2, 'webhook' => 'enviado'], $result);
        $this->assertCount(1, $this->requests);
        $this->assertSame('POST', $this->requests[0]['method']);
        $this->assertSame('https://n8n.exemplo.com.br/webhook/alerta', $this->requests[0]['url']);
    }

    public function testWebhookLevaTokenEDadosDoAlerta(): void
    {
        $this->alerter()->alert($this->alert());

        $options = $this->requests[0]['options'];
        $this->assertContains('X-Mautic-Security-Token: tok3n', $options['headers']);

        $payload = json_decode((string) $options['body'], true);
        $this->assertSame('https://mkt.exemplo.com.br', $payload['instancia']);
        $this->assertSame('upload_blocked', $payload['tipo']);
        $this->assertSame('critical', $payload['severidade']);
        $this->assertSame('1.2.3.4', $payload['detalhes']['ip']);
        $this->assertSame('MauticSecurityPatcheBundle 0.3.0', $payload['plugin']);
    }

    public function testNotificacaoEscapaDadosDoAtacante(): void
    {
        $message = $this->alerter()->notificationMessage($this->alert());

        $this->assertStringNotContainsString('<img', $message);
        $this->assertStringContainsString('&lt;img src=x onerror=alert(1)&gt;.php', $message);
    }

    public function testAlertaRepetidoNaJanelaNaoNotificaNemEnviaWebhook(): void
    {
        $throttle = $this->createMock(AlertThrottle::class);
        $throttle->method('acquire')->willReturn(false);
        $this->throttle = $throttle;
        $this->notifications->expects($this->never())->method('addNotification');

        $result = $this->alerter()->alert($this->alert());

        $this->assertFalse($result['sent']);
        $this->assertCount(0, $this->requests);
    }

    public function testForcarIgnoraAJanela(): void
    {
        $throttle = $this->createMock(AlertThrottle::class);
        $throttle->expects($this->never())->method('acquire');
        $this->throttle = $throttle;

        $this->assertTrue($this->alerter()->alert($this->alert(), true)['sent']);
    }

    public function testFalhaDoWebhookNaoInterrompe(): void
    {
        $result = $this->alerter(new MockResponse('', ['error' => 'timeout']))->alert($this->alert());

        $this->assertSame('falhou', $result['webhook']);
        $this->assertSame(2, $result['admins']);
    }

    public function testWebhookComErroHttpEhInformado(): void
    {
        $this->assertSame('http 500', $this->alerter(new MockResponse('erro', ['http_code' => 500]))->alert($this->alert())['webhook']);
    }

    public function testSemUrlNaoChamaWebhook(): void
    {
        $this->config['security_alert_webhook_url'] = '';

        $this->assertSame('não configurado', $this->alerter()->alert($this->alert())['webhook']);
        $this->assertCount(0, $this->requests);
    }

    public function testUrlComEsquemaInvalidoEhRecusada(): void
    {
        $this->config['security_alert_webhook_url'] = 'file:///etc/passwd';

        $this->assertSame('url inválida', $this->alerter()->alert($this->alert())['webhook']);
        $this->assertCount(0, $this->requests);
    }

    public function testNotificacaoDesligadaNaoAvisaAdmins(): void
    {
        $this->config['security_alert_notify_admins'] = false;
        $this->notifications->expects($this->never())->method('addNotification');

        $this->assertSame(0, $this->alerter()->alert($this->alert())['admins']);
    }
}

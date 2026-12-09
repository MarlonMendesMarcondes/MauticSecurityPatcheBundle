<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Tests\Unit\Alert;

use Mautic\CoreBundle\Helper\CoreParametersHelper;
use Mautic\CoreBundle\Model\NotificationModel;
use Mautic\UserBundle\Entity\User;
use MauticPlugin\MauticSecurityPatcheBundle\Alert\AdminRecipients;
use MauticPlugin\MauticSecurityPatcheBundle\Alert\AlertThrottle;
use MauticPlugin\MauticSecurityPatcheBundle\Alert\ResponsibleContacts;
use MauticPlugin\MauticSecurityPatcheBundle\Alert\SecurityAlerter;
use MauticPlugin\MauticSecurityPatcheBundle\DTO\SecurityAlert;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\Mailer\Envelope;
use Symfony\Component\Mailer\MailerInterface;
use Symfony\Component\Mime\Email;
use Symfony\Component\Mime\RawMessage;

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
        'mailer_from_email'               => 'noreply@exemplo.com.br',
    ];

    /**
     * @var string[] e-mails do responsável (card do plugin + local.php)
     */
    private array $responsible = ['responsavel@exemplo.com.br'];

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

    /**
     * @var Email[]
     */
    private array $sentEmails = [];

    /**
     * @var string[]|null
     */
    private ?array $askedEmails = null;

    protected function setUp(): void
    {
        $this->notifications = $this->createMock(NotificationModel::class);
        $this->throttle      = $this->createMock(AlertThrottle::class);
        $this->throttle->method('acquire')->willReturn(true);
    }

    private function alerter(?MockResponse $response = null, int $usersWithEmail = 1): SecurityAlerter
    {
        $parameters = $this->createMock(CoreParametersHelper::class);
        $parameters->method('get')->willReturnCallback(fn (string $name, $default = null) => $this->config[$name] ?? $default);

        $contacts = $this->createMock(ResponsibleContacts::class);
        $contacts->method('emails')->willReturnCallback(fn () => $this->responsible);

        $recipients = $this->createMock(AdminRecipients::class);
        $recipients->method('findByEmails')->willReturnCallback(function (array $emails) use ($usersWithEmail): array {
            $this->askedEmails = $emails;

            return ([] === $emails || $usersWithEmail < 1) ? [] : array_map(fn () => new User(), range(1, $usersWithEmail));
        });

        $http = new MockHttpClient(function (string $method, string $url, array $options) use ($response) {
            $this->requests[] = ['method' => $method, 'url' => $url, 'options' => $options];

            return $response ?? new MockResponse('ok', ['http_code' => 200]);
        });

        $mailer = new class($this->sentEmails) implements MailerInterface {
            /**
             * @param Email[] $sent
             */
            public function __construct(private array &$sent)
            {
            }

            public function send(RawMessage $message, ?Envelope $envelope = null): void
            {
                if ($message instanceof Email) {
                    $this->sent[] = $message;
                }
            }
        };

        return new SecurityAlerter($parameters, $this->notifications, $recipients, $contacts, $http, $this->throttle, $this->createMock(LoggerInterface::class), '0.8.0', $mailer);
    }

    private function alert(): SecurityAlert
    {
        return new SecurityAlert('upload_blocked', 'Upload recusado', ['arquivo' => '<img src=x onerror=alert(1)>.php', 'ip' => '1.2.3.4'], SecurityAlert::SEVERITY_CRITICAL, '1.2.3.4');
    }

    public function testAvisaSoOResponsavelPorEmailESino(): void
    {
        $this->notifications->expects($this->once())->method('addNotification');

        $result = $this->alerter()->alert($this->alert());

        $this->assertSame(['sent' => true, 'users' => 1, 'webhook' => 'enviado', 'email' => 'enviado'], $result);
        $this->assertSame(['responsavel@exemplo.com.br'], $this->askedEmails, 'o sino vai só para quem tem o e-mail do responsável');
        $this->assertCount(1, $this->sentEmails);
        $this->assertSame(['responsavel@exemplo.com.br'], array_map(fn ($a) => $a->getAddress(), $this->sentEmails[0]->getTo()));
        $this->assertSame('noreply@exemplo.com.br', $this->sentEmails[0]->getFrom()[0]->getAddress());
    }

    public function testSemResponsavelNinguemEhAvisadoAlemDoLogEWebhook(): void
    {
        $this->responsible = [];
        $this->notifications->expects($this->never())->method('addNotification');

        $result = $this->alerter()->alert($this->alert());

        $this->assertSame(0, $result['users']);
        $this->assertSame('não configurado', $result['email']);
        $this->assertCount(0, $this->sentEmails);
        $this->assertSame('enviado', $result['webhook']);
    }

    public function testResponsavelSemUsuarioNaInstanciaRecebeSoEmail(): void
    {
        $this->notifications->expects($this->never())->method('addNotification');

        $result = $this->alerter(null, 0)->alert($this->alert());

        $this->assertSame(0, $result['users']);
        $this->assertSame('enviado', $result['email']);
    }

    public function testEmailTemHtmlETextoComAssuntoDaInstancia(): void
    {
        $this->alerter()->alert($this->alert());

        $email = $this->sentEmails[0];
        $this->assertSame('[Segurança · Crítico] Upload recusado — mkt.exemplo.com.br', $email->getSubject());
        $this->assertStringContainsString('arquivo: <img src=x onerror=alert(1)>.php', (string) $email->getTextBody());
        $this->assertStringNotContainsString('<img', (string) $email->getHtmlBody());
        $this->assertStringContainsString('Abrir o Mautic', (string) $email->getHtmlBody());
    }

    public function testSinoDesligadoMantemOEmail(): void
    {
        $this->config['security_alert_notify_bell'] = false;
        $this->notifications->expects($this->never())->method('addNotification');

        $result = $this->alerter()->alert($this->alert());

        $this->assertSame(0, $result['users']);
        $this->assertSame('enviado', $result['email']);
    }

    public function testWebhookLevaTokenEDadosDoAlerta(): void
    {
        $this->alerter()->alert($this->alert());

        $options = $this->requests[0]['options'];
        $this->assertContains('X-Mautic-Security-Token: tok3n', $options['headers']);

        $payload = json_decode((string) $options['body'], true);
        $this->assertSame('https://mkt.exemplo.com.br', $payload['instancia']);
        $this->assertSame('upload_blocked', $payload['tipo']);
        $this->assertSame('1.2.3.4', $payload['detalhes']['ip']);
        $this->assertSame('MauticSecurityPatcheBundle 0.8.0', $payload['plugin']);
        $this->assertArrayHasKey('data_hora_local', $payload);
    }

    public function testNotificacaoEscapaDadosDoAtacante(): void
    {
        $message = $this->alerter()->notificationMessage($this->alert());

        $this->assertStringNotContainsString('<img', $message);
        $this->assertStringContainsString('&lt;img src=x onerror=alert(1)&gt;.php', $message);
    }

    public function testAlertaRepetidoNaJanelaNaoAvisaNinguem(): void
    {
        $throttle = $this->createMock(AlertThrottle::class);
        $throttle->method('acquire')->willReturn(false);
        $this->throttle = $throttle;
        $this->notifications->expects($this->never())->method('addNotification');

        $result = $this->alerter()->alert($this->alert());

        $this->assertFalse($result['sent']);
        $this->assertCount(0, $this->requests);
        $this->assertCount(0, $this->sentEmails);
    }

    public function testForcarIgnoraAJanela(): void
    {
        $throttle = $this->createMock(AlertThrottle::class);
        $throttle->expects($this->never())->method('acquire');
        $this->throttle = $throttle;

        $this->assertTrue($this->alerter()->alert($this->alert(), true)['sent']);
    }

    public function testFalhaDoWebhookNaoInterrompeOsOutrosCanais(): void
    {
        $result = $this->alerter(new MockResponse('', ['error' => 'timeout']))->alert($this->alert());

        $this->assertSame('falhou', $result['webhook']);
        $this->assertSame('enviado', $result['email']);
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
}

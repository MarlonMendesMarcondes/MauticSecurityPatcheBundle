<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Alert;

use Mautic\CoreBundle\Helper\CoreParametersHelper;
use Mautic\CoreBundle\Model\NotificationModel;
use MauticPlugin\MauticSecurityPatcheBundle\DTO\SecurityAlert;
use Mautic\UserBundle\Entity\User;
use Psr\Log\LoggerInterface;
use Symfony\Component\Mailer\MailerInterface;
use Symfony\Component\Mime\Address;
use Symfony\Component\Mime\Email;
use Symfony\Contracts\HttpClient\HttpClientInterface;

/**
 * Canal único de alertas do plugin.
 *
 * Todo alerta vai para o log. Se não estiver dentro da janela de repetição,
 * vai também para o(s) responsável(is) pela instância (ResponsibleContacts:
 * card do plugin + security_alert_email): e-mail pelo envio que a instância já
 * usa e notificação no sino, se o responsável tiver usuário na instância. Se
 * configurado, também POST JSON no webhook (n8n). Nunca para todos os admins. Falha de um canal não impede os outros nem quebra a
 * requisição que gerou o alerta.
 */
class SecurityAlerter
{
    public const WEBHOOK_TIMEOUT = 5;

    public function __construct(
        private CoreParametersHelper $parameters,
        private NotificationModel $notificationModel,
        private AdminRecipients $recipients,
        private ResponsibleContacts $contacts,
        private HttpClientInterface $httpClient,
        private AlertThrottle $throttle,
        private LoggerInterface $logger,
        private string $pluginVersion = '',
        private ?MailerInterface $mailer = null,
    ) {
    }

    /**
     * @return array{sent: bool, users: int, webhook: string, email: string}
     */
    public function alert(SecurityAlert $alert, bool $force = false): array
    {
        $level = SecurityAlert::SEVERITY_CRITICAL === $alert->severity ? 'critical' : 'warning';
        $this->logger->log($level, 'MauticSecurityPatche: '.$alert->title, ['tipo' => $alert->type] + $alert->details);

        $window = max(0, (int) $this->parameters->get('security_alert_throttle_minutes', 360)) * 60;

        if (!$force && !$this->throttle->acquire($alert->throttleKey(), $window)) {
            return ['sent' => false, 'users' => 0, 'webhook' => 'agrupado', 'email' => 'agrupado'];
        }

        $emails  = $this->contacts->emails();
        $users   = $this->parameters->get('security_alert_notify_bell', true) ? $this->notifyUsers($alert, $this->recipientUsers($emails)) : 0;
        $webhook = $this->sendWebhook($alert);
        $email   = $this->sendEmail($alert, $emails);

        return ['sent' => true, 'users' => $users, 'webhook' => $webhook, 'email' => $email];
    }

    /**
     * @param string[] $emails
     *
     * @return User[]
     */
    private function recipientUsers(array $emails): array
    {
        try {
            return $this->recipients->findByEmails($emails);
        } catch (\Throwable $e) {
            $this->logger->error('MauticSecurityPatche: não foi possível listar quem recebe o alerta', ['erro' => $e->getMessage()]);

            return [];
        }
    }

    /**
     * @param User[] $admins
     */
    private function notifyUsers(SecurityAlert $alert, array $admins): int
    {
        $message = $this->notificationMessage($alert);
        $sent    = 0;

        foreach ($admins as $admin) {
            try {
                $this->notificationModel->addNotification(
                    $message,
                    'security',
                    false,
                    'Alerta de segurança: '.htmlspecialchars($alert->title, ENT_QUOTES),
                    'ri-shield-flash-line',
                    null,
                    $admin
                );
                ++$sent;
            } catch (\Throwable $e) {
                $this->logger->error('MauticSecurityPatche: falha ao notificar responsável', ['erro' => $e->getMessage()]);
            }
        }

        return $sent;
    }

    /**
     * Os detalhes trazem dados do atacante (nome de arquivo, rota, IP): tudo é
     * escapado antes de ir para a tela do Mautic.
     */
    public function notificationMessage(SecurityAlert $alert): string
    {
        $lines = [];

        foreach ($alert->details as $key => $value) {
            $lines[] = sprintf('<strong>%s:</strong> %s', htmlspecialchars((string) $key, ENT_QUOTES), htmlspecialchars((string) $value, ENT_QUOTES));
        }

        // O Mautic passa a notificação por strict_html, que remove <br>, <p> e <div>.
        return implode(' · ', $lines);
    }

    /**
     * @return array<string, mixed>
     */
    public function webhookPayload(SecurityAlert $alert): array
    {
        return [
            'instancia'  => (string) $this->parameters->get('site_url', ''),
            'servidor'   => (string) gethostname(),
            'tipo'       => $alert->type,
            'severidade' => $alert->severity,
            'titulo'     => $alert->title,
            'detalhes'   => $alert->details,
            'data_hora'  => gmdate('Y-m-d\TH:i:s\Z'),
            'plugin'     => 'MauticSecurityPatcheBundle '.$this->pluginVersion,
        ];
    }

    public function emailSubject(SecurityAlert $alert): string
    {
        $host = parse_url((string) $this->parameters->get('site_url', ''), PHP_URL_HOST) ?: (string) gethostname();

        return sprintf('[Alerta de segurança] %s — %s', $alert->title, $host);
    }

    public function emailBody(SecurityAlert $alert): string
    {
        $payload = $this->webhookPayload($alert);
        $lines   = [
            $alert->title,
            '',
            'Instância: '.$payload['instancia'],
            'Servidor: '.$payload['servidor'],
            'Severidade: '.$alert->severity,
            'Data/hora (UTC): '.$payload['data_hora'],
            '',
        ];

        foreach ($alert->details as $key => $value) {
            $lines[] = $key.': '.$value;
        }

        $lines[] = '';
        $lines[] = 'Enviado por '.$payload['plugin'].'. O mesmo alerta não se repete dentro da janela de '.(int) $this->parameters->get('security_alert_throttle_minutes', 360).' minutos.';

        return implode("\n", $lines);
    }

    /**
     * Só texto puro: os detalhes trazem dados do atacante e não podem virar HTML.
     *
     * @param string[] $to
     */
    private function sendEmail(SecurityAlert $alert, array $to): string
    {
        if ([] === $to) {
            return 'não configurado';
        }

        if (null === $this->mailer) {
            return 'sem envio de e-mail';
        }

        $from = (string) $this->parameters->get('mailer_from_email', '');

        try {
            $email = (new Email())
                ->to(...$to)
                ->subject($this->emailSubject($alert))
                ->text($this->emailBody($alert));

            if (false !== filter_var($from, FILTER_VALIDATE_EMAIL)) {
                $email->from(new Address($from, (string) $this->parameters->get('mailer_from_name', 'Mautic')));
            }

            $email->getHeaders()->addTextHeader('X-Mautic-Security-Alert', $alert->type);
            $this->mailer->send($email);
        } catch (\Throwable $e) {
            $this->logger->error('MauticSecurityPatche: falha ao enviar e-mail de alerta', ['erro' => $e->getMessage()]);

            return 'falhou';
        }

        return 'enviado';
    }

    private function sendWebhook(SecurityAlert $alert): string
    {
        $url = trim((string) $this->parameters->get('security_alert_webhook_url', ''));

        if ('' === $url) {
            return 'não configurado';
        }

        if (!in_array(parse_url($url, PHP_URL_SCHEME), ['http', 'https'], true)) {
            $this->logger->error('MauticSecurityPatche: URL do webhook de alerta inválida');

            return 'url inválida';
        }

        $headers = ['Content-Type' => 'application/json'];
        $token   = (string) $this->parameters->get('security_alert_webhook_token', '');

        if ('' !== $token) {
            $headers['X-Mautic-Security-Token'] = $token;
        }

        try {
            $status = $this->httpClient->request('POST', $url, [
                'headers'       => $headers,
                'json'          => $this->webhookPayload($alert),
                'timeout'       => self::WEBHOOK_TIMEOUT,
                'max_duration'  => self::WEBHOOK_TIMEOUT,
                'max_redirects' => 0,
            ])->getStatusCode();
        } catch (\Throwable $e) {
            $this->logger->error('MauticSecurityPatche: falha ao enviar webhook de alerta', ['erro' => $e->getMessage()]);

            return 'falhou';
        }

        if ($status >= 300) {
            $this->logger->error('MauticSecurityPatche: webhook de alerta respondeu '.$status);

            return 'http '.$status;
        }

        return 'enviado';
    }
}

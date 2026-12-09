<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Alert;

use Mautic\CoreBundle\Helper\CoreParametersHelper;
use Mautic\CoreBundle\Model\NotificationModel;
use MauticPlugin\MauticSecurityPatcheBundle\DTO\SecurityAlert;
use Psr\Log\LoggerInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;

/**
 * Canal único de alertas do plugin.
 *
 * Todo alerta vai para o log. Se não estiver dentro da janela de repetição,
 * também vira notificação para cada admin ativo e, se configurado, POST JSON
 * no webhook (n8n). Falha de um canal não impede os outros nem quebra a
 * requisição que gerou o alerta.
 */
class SecurityAlerter
{
    public const WEBHOOK_TIMEOUT = 5;

    public function __construct(
        private CoreParametersHelper $parameters,
        private NotificationModel $notificationModel,
        private AdminRecipients $recipients,
        private HttpClientInterface $httpClient,
        private AlertThrottle $throttle,
        private LoggerInterface $logger,
        private string $pluginVersion = '',
    ) {
    }

    /**
     * @return array{sent: bool, admins: int, webhook: string}
     */
    public function alert(SecurityAlert $alert, bool $force = false): array
    {
        $level = SecurityAlert::SEVERITY_CRITICAL === $alert->severity ? 'critical' : 'warning';
        $this->logger->log($level, 'MauticSecurityPatche: '.$alert->title, ['tipo' => $alert->type] + $alert->details);

        $window = max(0, (int) $this->parameters->get('security_alert_throttle_minutes', 360)) * 60;

        if (!$force && !$this->throttle->acquire($alert->throttleKey(), $window)) {
            return ['sent' => false, 'admins' => 0, 'webhook' => 'agrupado'];
        }

        $admins  = $this->parameters->get('security_alert_notify_admins', true) ? $this->notifyAdmins($alert) : 0;
        $webhook = $this->sendWebhook($alert);

        return ['sent' => true, 'admins' => $admins, 'webhook' => $webhook];
    }

    private function notifyAdmins(SecurityAlert $alert): int
    {
        try {
            $admins = $this->recipients->findActiveAdmins();
        } catch (\Throwable $e) {
            $this->logger->error('MauticSecurityPatche: não foi possível listar os admins', ['erro' => $e->getMessage()]);

            return 0;
        }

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
                $this->logger->error('MauticSecurityPatche: falha ao notificar admin', ['erro' => $e->getMessage()]);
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

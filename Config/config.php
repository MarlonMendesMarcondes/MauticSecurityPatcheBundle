<?php

declare(strict_types=1);

return [
    'name'        => 'Mautic Security Patche',
    'description' => 'Proteções contra execução de código e detecção de invasão: log sem tags PHP, bloqueio de upload de PHP, autoteste de exposição e alertas.',
    'version'     => '0.3.0',
    'author'      => 'Educa Insights',


    'parameters' => [
        // Webhook (ex.: n8n) que recebe cada alerta em JSON. Vazio = só log e notificação.
        'security_alert_webhook_url' => '',
        // Se preenchido, vai no header X-Mautic-Security-Token para o webhook conferir a origem.
        'security_alert_webhook_token' => '',
        // Mesmo alerta (tipo + chave, ex.: upload recusado do mesmo IP) sai no máximo
        // uma vez nesta janela. O log registra todos. 0 = sem limite.
        'security_alert_throttle_minutes' => 360,
        // Notificação dentro do Mautic para cada admin ativo.
        'security_alert_notify_admins' => true,
    ],
];

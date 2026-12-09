<?php

declare(strict_types=1);

return [
    'name'        => 'Mautic Security Patche',
    'description' => 'Proteções contra execução de código e detecção de invasão: log sem tags PHP, bloqueio de upload de PHP, autoteste de exposição e alertas.',
    'version'     => '0.8.0',
    'author'      => 'Educa Insights',

    'parameters' => [
        // Webhook (ex.: n8n) que recebe cada alerta em JSON. Vazio = só log e notificação.
        'security_alert_webhook_url' => '',
        // Se preenchido, vai no header X-Mautic-Security-Token para o webhook conferir a origem.
        'security_alert_webhook_token' => '',
        // Mesmo alerta (tipo + chave, ex.: upload recusado do mesmo IP) sai no máximo
        // uma vez nesta janela. O log registra todos. 0 = sem limite.
        'security_alert_throttle_minutes' => 360,
        // Quem recebe os alertas é o responsável cadastrado no card do plugin (página de
        // Plugins). Aqui, e-mails extras, além do responsável.
        'security_alert_email' => [],
        // Notificação no sino para o responsável, se ele tiver usuário na instância.
        'security_alert_notify_bell' => true,

        // Autoteste de exposição (mautic:security:selftest). Vazio = usa o site_url.
        'security_selftest_base_url' => '',
        // IP para onde o autoteste resolve o host do site (ex.: 127.0.0.1), quando o
        // servidor não alcança o próprio domínio público. Vazio = DNS normal.
        'security_selftest_resolve_ip' => '',

        // Varredura (mautic:security:scan): caminhos, relativos à raiz do Mautic,
        // que não devem ser apontados (ex.: um arquivo legítimo conferido à mão).
        'security_scan_ignore' => [],

        // SessionGuard: derruba a sessão cujo usuário mudou sem novo login (sessão forjada).
        'security_session_guard' => true,
        // true = sessão sem vínculo (aberta antes do plugin) também é derrubada, o que força
        // um novo login de todos. false = a sessão é vinculada na primeira requisição.
        'security_session_strict' => false,

        // Conferência de admins (mautic:security:admins): usuários que não entram na conferência
        // (ex.: contas de integração criadas por script, sem registro no audit_log).
        'security_admin_watch_ignore' => [],
    ],
];

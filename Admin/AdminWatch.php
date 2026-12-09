<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Admin;

use Mautic\CoreBundle\Helper\CoreParametersHelper;
use MauticPlugin\MauticSecurityPatcheBundle\DTO\SecurityAlert;

/**
 * Compara os admins atuais com a última lista conhecida.
 *
 * - Admin novo sem registro no audit_log (criação/alteração do usuário ou do
 *   perfil desde a última conferência) = inserido ou promovido direto no
 *   banco: alerta crítico. Foi assim que o admin "pentest" apareceu.
 * - Admin novo com registro = criado pela tela: aviso, com quem criou e o IP
 *   (um invasor com sessão de admin também cria pela tela).
 * - Hash da senha de um admin mudou: aviso. O Mautic não registra troca de
 *   senha no audit_log, então não dá para separar redefinição legítima de
 *   alteração no banco.
 *
 * Na primeira conferência não há lista anterior: grava a lista e alerta os
 * admins adicionados nos últimos BASELINE_DAYS dias sem nenhum registro de
 * criação, para não engolir um invasor que já esteja lá. Como a limpeza de
 * manutenção do Mautic apaga o audit_log antigo (ex.: 30 dias), aqui também
 * vale o users.created_by_user, que o Mautic preenche na criação pela tela ou
 * pela API e que fica vazio num INSERT direto. Nas conferências seguintes o
 * audit_log é recente e continua sendo exigido.
 */
class AdminWatch
{
    public const BASELINE_DAYS = 90;

    private const STATE_FILE = 'admins.json';

    public function __construct(
        private AdminDirectory $directory,
        private CoreParametersHelper $parameters,
        private string $stateDir,
    ) {
    }

    /**
     * @return array{first_run: bool, admins: int, alerts: SecurityAlert[]}
     */
    public function check(?\DateTimeImmutable $now = null): array
    {
        $now ??= new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        $ignored = array_map('strtolower', array_map('strval', (array) $this->parameters->get('security_admin_watch_ignore', [])));
        $current = array_filter($this->directory->activeAdmins(), static fn (array $a): bool => !in_array(strtolower($a['username']), $ignored, true));
        $state   = $this->loadState();
        $alerts  = null === $state ? $this->firstRunAlerts($current, $now) : $this->compare($state, $current);

        $this->saveState($current, $now);

        return ['first_run' => null === $state, 'admins' => count($current), 'alerts' => $alerts];
    }

    /**
     * @param array{checked_at: string, admins: array<int, array<string, mixed>>} $state
     * @param array<int, array<string, mixed>>                                    $current
     *
     * @return SecurityAlert[]
     */
    private function compare(array $state, array $current): array
    {
        $outside  = [];
        $viaUi    = [];
        $password = [];

        foreach ($current as $id => $admin) {
            $previous = $state['admins'][$id] ?? null;

            if (null === $previous) {
                $trail = $this->directory->auditTrail($id, (int) $admin['role_id'], $state['checked_at']);
                $label = $this->label($id, $admin);

                if (null === $trail) {
                    $outside[$label] = sprintf('perfil %s, sem registro no audit_log desde %s UTC', $admin['role'], $state['checked_at']);
                } else {
                    $viaUi[$label] = sprintf('%s por %s (IP %s) em %s UTC', $trail['action'], $trail['user_name'], $trail['ip_address'], $trail['date_added']);
                }

                continue;
            }

            if (($previous['password_fingerprint'] ?? '') !== $admin['password_fingerprint']) {
                $password[$this->label($id, $admin)] = 'hash da senha mudou desde '.$state['checked_at'].' UTC';
            }
        }

        $alerts = [];

        if ([] !== $outside) {
            $alerts[] = new SecurityAlert('admin_added_outside_ui', 'Admin novo sem registro de criação no Mautic (possível inserção direta no banco)', $outside, SecurityAlert::SEVERITY_CRITICAL, implode(',', array_keys($outside)));
        }

        if ([] !== $viaUi) {
            $alerts[] = new SecurityAlert('admin_added', 'Admin novo criado ou promovido pela tela', $viaUi, SecurityAlert::SEVERITY_WARNING, implode(',', array_keys($viaUi)));
        }

        if ([] !== $password) {
            $alerts[] = new SecurityAlert('admin_password_changed', 'Senha de admin alterada', $password, SecurityAlert::SEVERITY_WARNING, implode(',', array_keys($password)).'|'.$state['checked_at']);
        }

        return $alerts;
    }

    /**
     * @param array<int, array<string, mixed>> $current
     *
     * @return SecurityAlert[]
     */
    private function firstRunAlerts(array $current, \DateTimeImmutable $now): array
    {
        $limit   = $now->modify('-'.self::BASELINE_DAYS.' days')->format('Y-m-d H:i:s');
        $suspect = [];

        foreach ($current as $id => $admin) {
            if (null === $admin['date_added'] || $admin['date_added'] < $limit || null !== ($admin['created_by'] ?? null)) {
                continue;
            }

            if (null === $this->directory->auditTrail($id, (int) $admin['role_id'], null)) {
                $suspect[$this->label($id, $admin)] = sprintf('adicionado em %s UTC, sem autor (created_by) e sem registro de criação no audit_log', $admin['date_added']);
            }
        }

        if ([] === $suspect) {
            return [];
        }

        return [new SecurityAlert('admin_added_outside_ui', sprintf('Admin recente sem registro de criação no Mautic (últimos %d dias)', self::BASELINE_DAYS), $suspect, SecurityAlert::SEVERITY_CRITICAL, implode(',', array_keys($suspect)))];
    }

    /**
     * @param array<string, mixed> $admin
     */
    private function label(int $id, array $admin): string
    {
        return sprintf('%s (id %d, %s)', $admin['username'], $id, $admin['email']);
    }

    /**
     * @return array{checked_at: string, admins: array<int, array<string, mixed>>}|null
     */
    private function loadState(): ?array
    {
        $raw   = @file_get_contents($this->stateDir.'/'.self::STATE_FILE);
        $state = false === $raw ? null : json_decode($raw, true);

        if (!is_array($state) || !isset($state['checked_at'], $state['admins']) || !is_array($state['admins'])) {
            return null;
        }

        $admins = [];
        foreach ($state['admins'] as $id => $admin) {
            $admins[(int) $id] = (array) $admin;
        }

        return ['checked_at' => (string) $state['checked_at'], 'admins' => $admins];
    }

    /**
     * @param array<int, array<string, mixed>> $current
     */
    private function saveState(array $current, \DateTimeImmutable $now): void
    {
        if (!is_dir($this->stateDir) && !@mkdir($this->stateDir, 0750, true) && !is_dir($this->stateDir)) {
            return;
        }

        $admins = [];
        foreach ($current as $id => $admin) {
            $admins[$id] = ['username' => $admin['username'], 'role_id' => $admin['role_id'], 'password_fingerprint' => $admin['password_fingerprint']];
        }

        $path = $this->stateDir.'/'.self::STATE_FILE;
        @file_put_contents($path, (string) json_encode(['checked_at' => $now->format('Y-m-d H:i:s'), 'admins' => $admins], JSON_PRETTY_PRINT), LOCK_EX);
        @chmod($path, 0600);
    }
}

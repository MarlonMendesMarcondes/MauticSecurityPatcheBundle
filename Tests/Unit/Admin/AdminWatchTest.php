<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Tests\Unit\Admin;

use Mautic\CoreBundle\Helper\CoreParametersHelper;
use MauticPlugin\MauticSecurityPatcheBundle\Admin\AdminDirectory;
use MauticPlugin\MauticSecurityPatcheBundle\Admin\AdminWatch;
use MauticPlugin\MauticSecurityPatcheBundle\DTO\SecurityAlert;
use PHPUnit\Framework\TestCase;

class AdminWatchTest extends TestCase
{
    private string $dir;

    /**
     * @var array<int, array<string, mixed>>
     */
    private array $admins = [];

    /**
     * @var array<int, array<string, string>> id do usuário => registro do audit_log
     */
    private array $audit = [];

    /**
     * @var array<string, mixed>
     */
    private array $config = [];

    protected function setUp(): void
    {
        $this->dir    = sys_get_temp_dir().'/msec-admins-'.bin2hex(random_bytes(4));
        $this->admins = [
            1 => $this->admin('mmendes', '2025-01-10 12:00:00'),
            2 => $this->admin('educa', '2025-03-01 12:00:00'),
        ];
    }

    protected function tearDown(): void
    {
        exec('rm -rf '.escapeshellarg($this->dir));
    }

    /**
     * @return array<string, mixed>
     */
    private function admin(string $username, string $added, string $password = 'hash-a', ?string $createdBy = null): array
    {
        return ['username' => $username, 'email' => $username.'@exemplo.com.br', 'role_id' => 1, 'role' => 'Administrador', 'password_fingerprint' => substr(hash('sha256', $password), 0, 16), 'date_added' => $added, 'created_by' => $createdBy];
    }

    private function watch(): AdminWatch
    {
        $directory = $this->createMock(AdminDirectory::class);
        $directory->method('activeAdmins')->willReturnCallback(fn () => $this->admins);
        $directory->method('auditTrail')->willReturnCallback(fn (int $id) => $this->audit[$id] ?? null);

        $parameters = $this->createMock(CoreParametersHelper::class);
        $parameters->method('get')->willReturnCallback(fn (string $name, $default = null) => $this->config[$name] ?? $default);

        return new AdminWatch($directory, $parameters, $this->dir);
    }

    /**
     * @return array{first_run: bool, admins: int, alerts: SecurityAlert[]}
     */
    private function check(string $now): array
    {
        return $this->watch()->check(new \DateTimeImmutable($now, new \DateTimeZone('UTC')));
    }

    public function testPrimeiraConferenciaGravaListaSemAlertarAdminsAntigos(): void
    {
        $result = $this->check('2026-12-09 12:00:00');

        $this->assertTrue($result['first_run']);
        $this->assertSame(2, $result['admins']);
        $this->assertSame([], $result['alerts']);
        $this->assertFileExists($this->dir.'/admins.json');
        $this->assertStringNotContainsString('hash-a', (string) file_get_contents($this->dir.'/admins.json'));
    }

    public function testPrimeiraConferenciaPegaAdminRecenteSemRegistro(): void
    {
        $this->admins[13] = $this->admin('pentest', '2026-10-30 20:41:30');

        $alerts = $this->check('2026-12-09 12:00:00')['alerts'];

        $this->assertCount(1, $alerts);
        $this->assertSame('admin_added_outside_ui', $alerts[0]->type);
        $this->assertSame(SecurityAlert::SEVERITY_CRITICAL, $alerts[0]->severity);
        $this->assertArrayHasKey('pentest (id 13, pentest@exemplo.com.br)', $alerts[0]->details);
    }

    public function testPrimeiraConferenciaAceitaAdminComAutorMesmoSemAuditLog(): void
    {
        // Criado pela API em outubro; a limpeza do Mautic já apagou o audit_log daquela época.
        $this->admins[12] = $this->admin('tagsilva', '2026-10-22 20:22:18', 'hash-a', 'Marlon Mendes');
        $this->admins[13] = $this->admin('pentest', '2026-10-30 20:41:30');

        $alerts = $this->check('2026-12-09 12:00:00')['alerts'];

        $this->assertCount(1, $alerts);
        $this->assertSame(['pentest (id 13, pentest@exemplo.com.br)'], array_keys($alerts[0]->details));
    }

    public function testDepoisDaPrimeiraConferenciaAutorSemAuditLogAindaEhCritico(): void
    {
        $this->check('2026-12-09 12:00:00');
        // Um INSERT pode preencher created_by_user; o audit_log recente é que vale aqui.
        $this->admins[14] = $this->admin('disfarcado', '2026-12-09 12:05:00', 'hash-a', 'Marlon Mendes');

        $this->assertSame('admin_added_outside_ui', $this->check('2026-12-09 12:15:00')['alerts'][0]->type);
    }

    public function testAdminInseridoNoBancoGeraAlertaCritico(): void
    {
        $this->check('2026-12-09 12:00:00');
        $this->admins[13] = $this->admin('pentest', '2026-12-09 12:05:00');

        $result = $this->check('2026-12-09 12:15:00');

        $this->assertFalse($result['first_run']);
        $this->assertCount(1, $result['alerts']);
        $this->assertSame('admin_added_outside_ui', $result['alerts'][0]->type);
    }

    public function testAdminCriadoPelaTelaGeraAvisoComQuemCriou(): void
    {
        $this->check('2026-12-09 12:00:00');
        $this->admins[14] = $this->admin('novo', '2026-12-09 12:05:00');
        $this->audit[14]  = ['user_name' => 'Marlon', 'ip_address' => '203.0.113.5', 'date_added' => '2026-12-09 12:05:00', 'action' => 'user:create'];

        $alerts = $this->check('2026-12-09 12:15:00')['alerts'];

        $this->assertCount(1, $alerts);
        $this->assertSame('admin_added', $alerts[0]->type);
        $this->assertSame(SecurityAlert::SEVERITY_WARNING, $alerts[0]->severity);
        $this->assertStringContainsString('user:create por Marlon (IP 203.0.113.5)', (string) array_values($alerts[0]->details)[0]);
    }

    public function testSenhaDeAdminAlteradaGeraAviso(): void
    {
        $this->check('2026-12-09 12:00:00');
        $this->admins[1] = $this->admin('mmendes', '2025-01-10 12:00:00', 'hash-b');

        $alerts = $this->check('2026-12-09 12:15:00')['alerts'];

        $this->assertCount(1, $alerts);
        $this->assertSame('admin_password_changed', $alerts[0]->type);
    }

    public function testSemMudancaNaoAlertaEListaEhAtualizada(): void
    {
        $this->check('2026-12-09 12:00:00');
        $this->admins[13] = $this->admin('pentest', '2026-12-09 12:05:00');
        $this->check('2026-12-09 12:15:00');

        $this->assertSame([], $this->check('2026-12-09 12:30:00')['alerts'], 'o admin já entrou na lista na conferência anterior');
    }

    public function testUsuarioIgnoradoNaoEntraNaConferencia(): void
    {
        $this->config['security_admin_watch_ignore'] = ['ROBO01'];
        $this->check('2026-12-09 12:00:00');
        $this->admins[3] = $this->admin('robo01', '2026-12-09 12:05:00');

        $result = $this->check('2026-12-09 12:15:00');

        $this->assertSame([], $result['alerts']);
        $this->assertSame(2, $result['admins']);
    }
}

<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Tests\Unit\Scan;

use Mautic\CoreBundle\Helper\CoreParametersHelper;
use MauticPlugin\MauticSecurityPatcheBundle\DTO\ScanFinding;
use MauticPlugin\MauticSecurityPatcheBundle\Scan\SystemWritableChecker;
use PHPUnit\Framework\TestCase;

class SystemWritableCheckerTest extends TestCase
{
    private string $root;

    /**
     * @var array<string, mixed>
     */
    private array $config = [];

    protected function setUp(): void
    {
        if (function_exists('posix_geteuid') && 0 === posix_geteuid()) {
            $this->markTestSkipped('Como root tudo é gravável: rode os testes com um usuário comum.');
        }

        $this->root = sys_get_temp_dir().'/msec-writable-'.bin2hex(random_bytes(4));
        mkdir($this->root, 0755);
    }

    protected function tearDown(): void
    {
        if (isset($this->root)) {
            exec('chmod -R u+rwx '.escapeshellarg($this->root).' && rm -rf '.escapeshellarg($this->root));
        }
    }

    public function testFlagsWritableSystemDirectoryOnly(): void
    {
        $this->dir('usr/sbin', 0777);
        $this->dir('usr/bin', 0555);

        $findings = $this->check(directories: [$this->path('usr/sbin'), $this->path('usr/bin'), $this->path('nao/existe')]);

        $this->assertSame([$this->path('usr/sbin')], $this->paths($findings));
        $this->assertStringContainsString('pasta do sistema gravável', $findings[0]->reason);
        $this->assertStringContainsString('dono ', $findings[0]->reason);
    }

    public function testFlagsWritableFilesInsideProtectedDirectoryAsOneFinding(): void
    {
        $this->file('usr/sbin/sshd', 0666);
        $this->file('usr/sbin/ufw', 0666);
        $this->file('usr/sbin/useradd', 0555);
        chmod($this->path('usr/sbin'), 0555);

        $findings = $this->check(fileDirectories: [$this->path('usr/sbin')]);

        $this->assertSame([$this->path('usr/sbin')], $this->paths($findings));
        $this->assertStringContainsString('2 arquivo(s)', $findings[0]->reason);
        $this->assertStringContainsString('sshd, ufw', $findings[0]->reason);
        $this->assertStringNotContainsString('useradd', $findings[0]->reason);
    }

    public function testWritableDirectoryAndFilesBecomeOneFindingWithBothReasons(): void
    {
        $this->file('lsws/modules/cache.so', 0666);
        chmod($this->path('lsws/modules'), 0777);

        $findings = $this->check(directories: [$this->path('lsws/modules')], fileDirectories: [$this->path('lsws/modules')]);

        $this->assertCount(1, $findings);
        $this->assertStringContainsString('pasta do sistema gravável', $findings[0]->reason);
        $this->assertStringContainsString('1 arquivo(s)', $findings[0]->reason);
    }

    public function testSymlinkInsideDirectoryIsNotCounted(): void
    {
        $this->file('alvo/x', 0666);
        $this->dir('usr/bin', 0755);
        symlink($this->path('alvo/x'), $this->path('usr/bin/link'));
        chmod($this->path('usr/bin'), 0555);

        $this->assertSame([], $this->check(fileDirectories: [$this->path('usr/bin')]));
    }

    public function testGlobsAreExpandedAndSymlinkedDirectoryIsReportedOnce(): void
    {
        $this->dir('lsws/lsphp83/bin', 0777);
        $this->dir('lsws/lsphp74/bin', 0555);
        symlink($this->path('lsws/lsphp83/bin'), $this->path('sbin'));

        $findings = $this->check(directories: [$this->path('lsws/lsphp*/bin'), $this->path('sbin')]);

        $this->assertSame([$this->path('lsws/lsphp83/bin')], $this->paths($findings));
    }

    public function testFlagsScriptRunByRootCronWhenWritable(): void
    {
        $this->file('scripts/root.sh', 0666);
        $this->file('scripts/root-ok.sh', 0555);
        $this->file('scripts/nobody.sh', 0666);
        $this->file('html/bin/console', 0666);
        $this->dir('html/var', 0777);
        $this->file('etc/cron.d/mautic', implode("\n", [
            '# comentário '.$this->path('scripts/root.sh'),
            'SHELL=/bin/bash',
            'MAILTO=root',
            '* * * * * root '.$this->path('scripts/root.sh').' >/dev/null 2>&1',
            '0 0 * * * root '.$this->path('scripts/root-ok.sh'),
            '0 0 * * * root chown -R nobody:nogroup '.$this->path('html/var'),
            '* * * * * nobody '.$this->path('scripts/nobody.sh'),
            '@reboot root php '.$this->path('html/bin/console').' cache:clear',
        ]), 0644);

        $findings = $this->check(cronFiles: [$this->path('etc/cron.d/*')]);

        $this->assertSame([$this->path('html/bin/console'), $this->path('scripts/root.sh')], $this->paths($findings));
        $this->assertStringContainsString('executado como root (cron '.$this->path('etc/cron.d/mautic').')', $findings[1]->reason);
    }

    public function testFlagsExecOfRootSystemdUnitButNotOfOtherUser(): void
    {
        $this->file('scripts/worker-root.sh', 0666);
        $this->file('scripts/worker-nobody.sh', 0666);
        $this->file('systemd/a.service', "[Service]\nExecStart=-".$this->path('scripts/worker-root.sh')." --x\n", 0644);
        $this->file('systemd/b.service', "[Service]\nUser=nobody\nExecStart=".$this->path('scripts/worker-nobody.sh')."\n", 0644);

        $findings = $this->check(systemdUnits: [$this->path('systemd/*.service')]);

        $this->assertSame([$this->path('scripts/worker-root.sh')], $this->paths($findings));
        $this->assertStringContainsString('systemd a.service', $findings[0]->reason);
    }

    public function testFlagsWritableSingleFile(): void
    {
        $this->file('etc/crontab', '', 0666);
        $this->file('etc/passwd', '', 0444);

        $findings = $this->check(singleFiles: [$this->path('etc/crontab'), $this->path('etc/passwd'), $this->path('etc/nao-existe')]);

        $this->assertSame([$this->path('etc/crontab')], $this->paths($findings));
    }

    public function testIgnoredPathsAreDropped(): void
    {
        $this->dir('usr/sbin', 0777);
        $this->config['security_scan_ignore'] = [$this->path('usr/sbin')];

        $this->assertSame([], $this->check(directories: [$this->path('usr/sbin')]));
    }

    public function testDoesNothingWhenPrivileged(): void
    {
        $this->dir('usr/sbin', 0777);
        $checker = new SystemWritableChecker($this->parameters(), [$this->path('usr/sbin')], [], [], [], [], true);

        $this->assertTrue($checker->isPrivileged());
        $this->assertSame([], $checker->check());
    }

    /**
     * @param string[] $directories
     * @param string[] $fileDirectories
     * @param string[] $singleFiles
     * @param string[] $cronFiles
     * @param string[] $systemdUnits
     *
     * @return ScanFinding[]
     */
    private function check(array $directories = [], array $fileDirectories = [], array $singleFiles = [], array $cronFiles = [], array $systemdUnits = []): array
    {
        $checker = new SystemWritableChecker($this->parameters(), $directories, $fileDirectories, $singleFiles, $cronFiles, $systemdUnits, false);

        $this->assertFalse($checker->isPrivileged());

        return $checker->check();
    }

    private function parameters(): CoreParametersHelper
    {
        $parameters = $this->createMock(CoreParametersHelper::class);
        $parameters->method('get')->willReturnCallback(fn (string $key, mixed $default = null): mixed => $this->config[$key] ?? $default);

        return $parameters;
    }

    /**
     * @param ScanFinding[] $findings
     *
     * @return string[]
     */
    private function paths(array $findings): array
    {
        return array_map(static fn (ScanFinding $f): string => $f->path, $findings);
    }

    private function path(string $relative): string
    {
        return $this->root.'/'.$relative;
    }

    private function dir(string $relative, int $mode): void
    {
        @mkdir($this->path($relative), 0755, true);
        chmod($this->path($relative), $mode);
    }

    private function file(string $relative, string|int $content, ?int $mode = null): void
    {
        if (is_int($content)) {
            [$mode, $content] = [$content, '#!/bin/sh'];
        }

        @mkdir(dirname($this->path($relative)), 0755, true);
        file_put_contents($this->path($relative), $content);
        chmod($this->path($relative), $mode ?? 0644);
    }
}

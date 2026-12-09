<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Tests\Unit\EventListener;

use MauticPlugin\MauticSecurityPatcheBundle\Alert\SecurityAlerter;
use MauticPlugin\MauticSecurityPatcheBundle\DTO\SecurityAlert;
use MauticPlugin\MauticSecurityPatcheBundle\EventListener\UploadGuardSubscriber;
use MauticPlugin\MauticSecurityPatcheBundle\Upload\UploadInspector;
use PHPUnit\Framework\TestCase;
use Psr\Container\ContainerInterface;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\File\UploadedFile;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;

class UploadGuardSubscriberTest extends TestCase
{
    private function upload(string $name, string $content): UploadedFile
    {
        $path = (string) tempnam(sys_get_temp_dir(), 'msec');
        file_put_contents($path, $content);

        return new UploadedFile($path, $name, null, null, true);
    }

    /**
     * @param array<mixed> $files
     */
    private function handle(array $files, int $type = HttpKernelInterface::MAIN_REQUEST, ?LoggerInterface $logger = null, ?ContainerInterface $alerters = null): RequestEvent
    {
        $request = Request::create('/s/grapesjsbuilder/upload', 'POST', [], [], $files);
        $request->headers->set('X-Requested-With', 'XMLHttpRequest');
        $event   = new RequestEvent($this->createMock(HttpKernelInterface::class), $request, $type);

        (new UploadGuardSubscriber(new UploadInspector(), $logger ?? $this->createMock(LoggerInterface::class), $alerters))->onKernelRequest($event);

        return $event;
    }

    public function testUploadDePhpEhBarradoComRespostaJson(): void
    {
        $file   = $this->upload('shell.php', '<?php echo 1;');
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects($this->once())->method('warning');

        $event = $this->handle(['files' => [$file]], logger: $logger);

        $this->assertTrue($event->hasResponse());
        $this->assertSame(415, $event->getResponse()?->getStatusCode());
        $this->assertStringContainsString('application/json', (string) $event->getResponse()?->headers->get('Content-Type'));
        $this->assertFileDoesNotExist($file->getPathname());
    }

    public function testArquivoAninhadoEmFormularioEhConferido(): void
    {
        $event = $this->handle(['mauticform' => ['anexo' => $this->upload('cv.pdf.phtml', 'x')]]);

        $this->assertSame(415, $event->getResponse()?->getStatusCode());
    }

    public function testUploadComumSegue(): void
    {
        $event = $this->handle(['files' => [$this->upload('banner.png', "\x89PNG\r\n\x1a\n")]]);

        $this->assertFalse($event->hasResponse());
    }

    public function testSubRequisicaoNaoEhConferida(): void
    {
        $event = $this->handle(['files' => [$this->upload('shell.php', 'x')]], HttpKernelInterface::SUB_REQUEST);

        $this->assertFalse($event->hasResponse());
    }

    public function testRecusaGeraAlertaAgrupadoPorIp(): void
    {
        $alerter = $this->createMock(SecurityAlerter::class);
        $alerter->expects($this->once())->method('alert')->with($this->callback(
            fn (SecurityAlert $a): bool => 'upload_blocked' === $a->type && '127.0.0.1' === $a->dedupeKey && 'shell.php' === $a->details['arquivo']
        ))->willReturn(['sent' => true, 'users' => 1, 'webhook' => 'enviado', 'email' => 'enviado']);

        $locator = $this->createMock(ContainerInterface::class);
        $locator->method('get')->willReturn($alerter);

        $event = $this->handle(['files' => [$this->upload('shell.php', 'x')]], alerters: $locator);

        $this->assertSame(415, $event->getResponse()?->getStatusCode());
    }

    public function testFalhaNoAlertaNaoLiberaOUpload(): void
    {
        $locator = $this->createMock(ContainerInterface::class);
        $locator->method('get')->willThrowException(new \RuntimeException('banco fora'));

        $event = $this->handle(['files' => [$this->upload('shell.php', 'x')]], alerters: $locator);

        $this->assertSame(415, $event->getResponse()?->getStatusCode());
    }
}

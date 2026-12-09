<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\EventListener;

use MauticPlugin\MauticSecurityPatcheBundle\Upload\UploadInspector;
use Psr\Log\LoggerInterface;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\File\UploadedFile;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Confere todo arquivo enviado ao Mautic, em qualquer rota, antes do
 * controller: editor GrapesJS, editor de e-mail, ativos, API de arquivos,
 * importação e formulários públicos.
 *
 * Roda antes do roteamento e do firewall, para que nem um usuário logado nem
 * um formulário público consigam gravar PHP no disco.
 */
final class UploadGuardSubscriber implements EventSubscriberInterface
{
    public const PRIORITY = 512;

    public function __construct(
        private UploadInspector $inspector,
        private LoggerInterface $logger,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [KernelEvents::REQUEST => ['onKernelRequest', self::PRIORITY]];
    }

    public function onKernelRequest(RequestEvent $event): void
    {
        if (!$event->isMainRequest()) {
            return;
        }

        $request = $event->getRequest();

        if (0 === $request->files->count()) {
            return;
        }

        foreach ($this->uploadedFiles($request->files->all()) as $file) {
            $reason = $this->inspector->inspect($file->getClientOriginalName(), $file->getPathname());

            if (null === $reason) {
                continue;
            }

            $details = [
                'motivo'  => $reason,
                'arquivo' => $file->getClientOriginalName(),
                'rota'    => $request->getPathInfo(),
                'ip'      => (string) $request->getClientIp(),
            ];

            $this->logger->warning('MauticSecurityPatche: upload recusado', $details);

            @unlink($file->getPathname());
            $event->setResponse($this->refusal($request));

            return;
        }
    }

    /**
     * @param array<mixed> $files
     *
     * @return iterable<UploadedFile>
     */
    private function uploadedFiles(array $files): iterable
    {
        foreach ($files as $file) {
            if ($file instanceof UploadedFile) {
                yield $file;
            } elseif (is_array($file)) {
                yield from $this->uploadedFiles($file);
            }
        }
    }

    private function refusal(Request $request): Response
    {
        $message = 'Tipo de arquivo não permitido.';

        if ($request->isXmlHttpRequest() || str_contains((string) $request->headers->get('Accept'), 'json') || str_starts_with($request->getPathInfo(), '/api/')) {
            return new JsonResponse(['error' => $message, 'errors' => [['message' => $message, 'code' => Response::HTTP_UNSUPPORTED_MEDIA_TYPE]]], Response::HTTP_UNSUPPORTED_MEDIA_TYPE);
        }

        return new Response($message, Response::HTTP_UNSUPPORTED_MEDIA_TYPE, ['Content-Type' => 'text/plain; charset=UTF-8']);
    }
}

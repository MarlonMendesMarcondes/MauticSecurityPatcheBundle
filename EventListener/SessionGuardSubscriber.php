<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\EventListener;

use Mautic\CoreBundle\Helper\CoreParametersHelper;
use Mautic\UserBundle\Entity\User;
use MauticPlugin\MauticSecurityPatcheBundle\Alert\SecurityAlerter;
use MauticPlugin\MauticSecurityPatcheBundle\DTO\SecurityAlert;
use MauticPlugin\MauticSecurityPatcheBundle\Session\SessionBindingStore;
use Psr\Container\ContainerInterface;
use Psr\Log\LoggerInterface;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Http\Event\InteractiveLoginEvent;
use Symfony\Component\Security\Http\Event\LogoutEvent;
use Symfony\Component\Security\Http\SecurityEvents;

/**
 * Vincula cada sessão ao usuário que fez login nela e derruba a sessão se o
 * usuário mudar sem um novo login.
 *
 * O ataque: com acesso ao servidor, o invasor entrou com uma conta própria e
 * editou o arquivo de sessão trocando id, usuário e hash da senha pelos de um
 * admin. O Mautic só confere se o hash da sessão bate com o do banco, então
 * aceitava. Aqui, o vínculo gravado no login (fora do arquivo de sessão)
 * continua apontando para a conta original, e a troca é barrada.
 *
 * Sessão sem vínculo (aberta antes da instalação do plugin) é vinculada na
 * primeira requisição. Com security_session_strict = true, é derrubada.
 */
final class SessionGuardSubscriber implements EventSubscriberInterface
{
    // Depois do firewall (8), que carrega o usuário da sessão.
    public const REQUEST_PRIORITY = 7;

    private const GC_PROBABILITY = 100;

    public function __construct(
        private SessionBindingStore $store,
        private TokenStorageInterface $tokenStorage,
        private CoreParametersHelper $parameters,
        private LoggerInterface $logger,
        private ?ContainerInterface $alerters = null,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [
            SecurityEvents::INTERACTIVE_LOGIN => ['onInteractiveLogin', -100],
            LogoutEvent::class                => ['onLogout', 0],
            KernelEvents::REQUEST             => ['onKernelRequest', self::REQUEST_PRIORITY],
        ];
    }

    public function onInteractiveLogin(InteractiveLoginEvent $event): void
    {
        if (!$this->enabled()) {
            return;
        }

        $user      = $event->getAuthenticationToken()->getUser();
        $sessionId = $this->sessionId($event->getRequest());

        if (!$user instanceof User || null === $user->getId() || null === $sessionId) {
            return;
        }

        $this->store->bind($sessionId, (int) $user->getId());

        if (1 === random_int(1, self::GC_PROBABILITY)) {
            $this->store->collectGarbage(max(SessionBindingStore::MIN_MAX_AGE, (int) ini_get('session.gc_maxlifetime')));
        }
    }

    public function onLogout(LogoutEvent $event): void
    {
        $sessionId = $this->sessionId($event->getRequest());

        if (null !== $sessionId) {
            $this->store->forget($sessionId);
        }
    }

    public function onKernelRequest(RequestEvent $event): void
    {
        if (!$event->isMainRequest() || !$this->enabled()) {
            return;
        }

        $request   = $event->getRequest();
        $sessionId = $this->sessionId($request);
        $user      = $this->tokenStorage->getToken()?->getUser();

        if (null === $sessionId || !$user instanceof User || null === $user->getId()) {
            return;
        }

        $sessionUserId = (int) $user->getId();
        $boundUserId   = $this->store->userIdFor($sessionId);

        if ($boundUserId === $sessionUserId) {
            return;
        }

        if (null === $boundUserId) {
            if (!$this->parameters->get('security_session_strict', false)) {
                $this->store->bind($sessionId, $sessionUserId);

                return;
            }

            $this->logger->notice('MauticSecurityPatche: sessão sem vínculo derrubada (modo estrito)', ['usuario' => $user->getUserIdentifier()]);
            $this->terminate($event, $request, $sessionId);

            return;
        }

        $details = [
            'usuario_na_sessao' => sprintf('%s (id %d)', $user->getUserIdentifier(), $sessionUserId),
            'login_feito_por'   => sprintf('id %d', $boundUserId),
            'ip'                => (string) $request->getClientIp(),
            'rota'              => $request->getPathInfo(),
            'navegador'         => mb_substr((string) $request->headers->get('User-Agent'), 0, 200),
        ];

        $this->raiseAlert($details, $sessionId);
        $this->terminate($event, $request, $sessionId);
    }

    private function terminate(RequestEvent $event, Request $request, string $sessionId): void
    {
        $this->store->forget($sessionId);
        $this->tokenStorage->setToken(null);

        if ($request->hasSession()) {
            $request->getSession()->invalidate();
        }

        if ($request->isXmlHttpRequest() || str_contains((string) $request->headers->get('Accept'), 'json')) {
            $event->setResponse(new JsonResponse(['error' => 'Sessão encerrada por segurança. Faça login novamente.'], Response::HTTP_UNAUTHORIZED));

            return;
        }

        $event->setResponse(new RedirectResponse($request->getBasePath().'/s/login'));
    }

    /**
     * @param array<string, string> $details
     */
    private function raiseAlert(array $details, string $sessionId): void
    {
        $this->logger->critical('MauticSecurityPatche: sessão com usuário trocado sem login', $details);

        if (null === $this->alerters) {
            return;
        }

        try {
            /** @var SecurityAlerter $alerter */
            $alerter = $this->alerters->get(SecurityAlerter::class);
            $alerter->alert(new SecurityAlert(
                'session_user_swap',
                'Sessão com usuário trocado sem login (possível sessão forjada)',
                $details,
                SecurityAlert::SEVERITY_CRITICAL,
                hash('sha256', $sessionId)
            ));
        } catch (\Throwable $e) {
            $this->logger->error('MauticSecurityPatche: falha ao gerar alerta de sessão', ['erro' => $e->getMessage()]);
        }
    }

    private function sessionId(Request $request): ?string
    {
        if (!$request->hasSession()) {
            return null;
        }

        $session = $request->getSession();

        if (!$session->isStarted() && !$request->hasPreviousSession()) {
            return null;
        }

        $id = $session->getId();

        return '' === $id ? null : $id;
    }

    private function enabled(): bool
    {
        return (bool) $this->parameters->get('security_session_guard', true);
    }
}

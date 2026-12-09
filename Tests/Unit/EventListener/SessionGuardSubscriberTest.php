<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Tests\Unit\EventListener;

use Mautic\CoreBundle\Helper\CoreParametersHelper;
use Mautic\UserBundle\Entity\User;
use MauticPlugin\MauticSecurityPatcheBundle\Alert\SecurityAlerter;
use MauticPlugin\MauticSecurityPatcheBundle\DTO\SecurityAlert;
use MauticPlugin\MauticSecurityPatcheBundle\EventListener\SessionGuardSubscriber;
use MauticPlugin\MauticSecurityPatcheBundle\Session\SessionBindingStore;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Psr\Container\ContainerInterface;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Http\Event\InteractiveLoginEvent;
use Symfony\Component\Security\Http\Event\LogoutEvent;

class SessionGuardSubscriberTest extends TestCase
{
    private string $dir;
    private SessionBindingStore $store;
    private TokenStorage $tokens;
    private Session $session;

    /**
     * @var array<string, mixed>
     */
    private array $config = [];

    /**
     * @var SecurityAlerter&MockObject
     */
    private SecurityAlerter $alerter;

    protected function setUp(): void
    {
        $this->dir     = sys_get_temp_dir().'/msec-guard-'.bin2hex(random_bytes(4));
        $this->store   = new SessionBindingStore($this->dir);
        $this->tokens  = new TokenStorage();
        $this->session = new Session(new MockArraySessionStorage());
        $this->session->start();
        $this->alerter = $this->createMock(SecurityAlerter::class);
    }

    protected function tearDown(): void
    {
        exec('rm -rf '.escapeshellarg($this->dir));
    }

    private function user(int $id, string $username): User
    {
        $user = new User();
        $user->setUsername($username);
        (new \ReflectionProperty(User::class, 'id'))->setValue($user, $id);

        return $user;
    }

    private function subscriber(): SessionGuardSubscriber
    {
        $parameters = $this->createMock(CoreParametersHelper::class);
        $parameters->method('get')->willReturnCallback(fn (string $name, $default = null) => $this->config[$name] ?? $default);

        $locator = $this->createMock(ContainerInterface::class);
        $locator->method('get')->willReturn($this->alerter);

        return new SessionGuardSubscriber($this->store, $this->tokens, $parameters, $this->createMock(LoggerInterface::class), $locator);
    }

    private function request(bool $ajax = false): Request
    {
        $request = Request::create('/s/dashboard');
        $request->setSession($this->session);

        if ($ajax) {
            $request->headers->set('X-Requested-With', 'XMLHttpRequest');
        }

        return $request;
    }

    private function login(User $user): void
    {
        $token = new UsernamePasswordToken($user, 'main', ['ROLE_ADMIN']);
        $this->tokens->setToken($token);
        $this->subscriber()->onInteractiveLogin(new InteractiveLoginEvent($this->request(), $token));
    }

    /**
     * Simula o invasor editando o arquivo de sessão: o usuário muda sem login.
     */
    private function forgeSessionAs(User $user): void
    {
        $this->tokens->setToken(new UsernamePasswordToken($user, 'main', ['ROLE_ADMIN']));
    }

    private function handle(bool $ajax = false): RequestEvent
    {
        $event = new RequestEvent($this->createMock(HttpKernelInterface::class), $this->request($ajax), HttpKernelInterface::MAIN_REQUEST);
        $this->subscriber()->onKernelRequest($event);

        return $event;
    }

    public function testSessaoNormalSegue(): void
    {
        $this->login($this->user(1, 'mmendes'));

        $this->assertFalse($this->handle()->hasResponse());
        $this->assertNotNull($this->tokens->getToken());
    }

    public function testSessaoForjadaEhDerrubadaEAlertada(): void
    {
        $this->login($this->user(13, 'pentest'));
        $this->alerter->expects($this->once())->method('alert')->with($this->callback(
            fn (SecurityAlert $a): bool => 'session_user_swap' === $a->type
                && 'mmendes (id 1)' === $a->details['usuario_na_sessao']
                && 'id 13' === $a->details['login_feito_por']
        ))->willReturn(['sent' => true, 'users' => 1, 'webhook' => 'enviado', 'email' => 'enviado']);

        $this->forgeSessionAs($this->user(1, 'mmendes'));
        $event = $this->handle();

        $this->assertSame(302, $event->getResponse()?->getStatusCode());
        $this->assertSame('/s/login', $event->getResponse()?->headers->get('Location'));
        $this->assertNull($this->tokens->getToken());
        $this->assertNull($this->store->userIdFor($this->session->getId()));
    }

    public function testSessaoForjadaEmAjaxRecebe401(): void
    {
        $this->login($this->user(13, 'pentest'));
        $this->forgeSessionAs($this->user(1, 'mmendes'));

        $this->assertSame(401, $this->handle(true)->getResponse()?->getStatusCode());
    }

    public function testSessaoSemVinculoEhVinculadaNaPrimeiraRequisicao(): void
    {
        $this->forgeSessionAs($this->user(7, 'antigo'));

        $this->assertFalse($this->handle()->hasResponse());
        $this->assertSame(7, $this->store->userIdFor($this->session->getId()));
    }

    public function testModoEstritoDerrubaSessaoSemVinculo(): void
    {
        $this->config['security_session_strict'] = true;
        $this->alerter->expects($this->never())->method('alert');
        $this->forgeSessionAs($this->user(7, 'antigo'));

        $this->assertSame(302, $this->handle()->getResponse()?->getStatusCode());
    }

    public function testLogoutApagaVinculo(): void
    {
        $this->login($this->user(1, 'mmendes'));
        $this->subscriber()->onLogout(new LogoutEvent($this->request(), $this->tokens->getToken()));

        $this->assertNull($this->store->userIdFor($this->session->getId()));
    }

    public function testDesligadoNaoFazNada(): void
    {
        $this->config['security_session_guard'] = false;
        $this->forgeSessionAs($this->user(1, 'mmendes'));

        $this->assertFalse($this->handle()->hasResponse());
        $this->assertNull($this->store->userIdFor($this->session->getId()));
    }

    public function testRequisicaoSemUsuarioLogadoNaoFazNada(): void
    {
        $this->assertFalse($this->handle()->hasResponse());
    }
}

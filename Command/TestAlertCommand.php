<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Command;

use MauticPlugin\MauticSecurityPatcheBundle\Alert\SecurityAlerter;
use MauticPlugin\MauticSecurityPatcheBundle\DTO\SecurityAlert;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Envia um alerta de teste por todos os canais, ignorando o limite de
 * repetição. Serve para conferir a notificação e o webhook depois de instalar.
 */
class TestAlertCommand extends Command
{
    public function __construct(private SecurityAlerter $alerter)
    {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->setName('mautic:security:test-alert')
            ->setDescription('Envia um alerta de segurança de teste por todos os canais (notificação, e-mail e webhook).');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $result = $this->alerter->alert(new SecurityAlert(
            'test',
            'Teste do canal de alertas',
            ['mensagem' => 'Se você recebeu isto, os alertas de segurança estão funcionando.'],
            SecurityAlert::SEVERITY_WARNING
        ), true);

        $output->writeln(sprintf('Notificação no sino: %d usuário(s)', $result['users']));
        $output->writeln(sprintf('Webhook: %s', $result['webhook']));
        $output->writeln(sprintf('E-mail: %s', $result['email']));

        $failed = in_array($result['webhook'], ['falhou', 'url inválida'], true) || str_starts_with($result['webhook'], 'http ') || 'falhou' === $result['email'];

        return $failed ? Command::FAILURE : Command::SUCCESS;
    }
}

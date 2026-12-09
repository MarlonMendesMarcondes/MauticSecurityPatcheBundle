<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Command;

use MauticPlugin\MauticSecurityPatcheBundle\Admin\AdminWatch;
use MauticPlugin\MauticSecurityPatcheBundle\Alert\SecurityAlerter;
use MauticPlugin\MauticSecurityPatcheBundle\DTO\SecurityAlert;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Confere os admins contra a última lista conhecida, para rodar no cron
 * (ex.: a cada 15 min). Saída: 0 = nada crítico; 1 = admin novo sem registro.
 */
class AdminWatchCommand extends Command
{
    public const EXIT_CRITICAL = 1;

    public function __construct(
        private AdminWatch $watch,
        private SecurityAlerter $alerter,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->setName('mautic:security:admins')
            ->setDescription('Alerta quando aparece admin sem registro de criação no Mautic (inserido direto no banco) ou quando a senha de um admin muda.')
            ->addOption('no-alert', null, InputOption::VALUE_NONE, 'Só mostra o resultado, sem gerar alerta.');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $result = $this->watch->check();

        $output->writeln(sprintf('%d admin(s) ativo(s).%s', $result['admins'], $result['first_run'] ? ' Primeira conferência: lista de referência gravada.' : ''));

        $critical = false;

        foreach ($result['alerts'] as $alert) {
            $critical = $critical || SecurityAlert::SEVERITY_CRITICAL === $alert->severity;
            $output->writeln(sprintf('<%s>[%s] %s</>', SecurityAlert::SEVERITY_CRITICAL === $alert->severity ? 'error' : 'comment', $alert->severity, $alert->title));

            foreach ($alert->details as $who => $what) {
                $output->writeln(sprintf('  - %s: %s', $who, $what));
            }

            if (!$input->getOption('no-alert')) {
                $this->alerter->alert($alert);
            }
        }

        if ([] === $result['alerts']) {
            $output->writeln('<info>Nenhuma mudança suspeita.</info>');
        }

        return $critical ? self::EXIT_CRITICAL : Command::SUCCESS;
    }
}

<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Command;

use MauticPlugin\MauticSecurityPatcheBundle\Alert\SecurityAlerter;
use MauticPlugin\MauticSecurityPatcheBundle\DTO\ProbeResult;
use MauticPlugin\MauticSecurityPatcheBundle\DTO\SecurityAlert;
use MauticPlugin\MauticSecurityPatcheBundle\SelfTest\ExposureSelfTest;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Autoteste de exposição, para rodar no cron (ex.: a cada hora).
 *
 * Saída: 0 = nada exposto; 1 = algo exposto (gera alerta); 2 = não conseguiu
 * acessar o site (gera alerta de aviso).
 */
class SelfTestCommand extends Command
{
    public const EXIT_EXPOSED     = 1;
    public const EXIT_UNREACHABLE = 2;

    public function __construct(
        private ExposureSelfTest $selfTest,
        private SecurityAlerter $alerter,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->setName('mautic:security:selftest')
            ->setDescription('Confere pela URL pública se .env, .git, config, logs ou PHP em media/ estão expostos.')
            ->addOption('no-alert', null, InputOption::VALUE_NONE, 'Só mostra o resultado, sem gerar alerta.');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $results = $this->selfTest->run();

        $table = new Table($output);
        $table->setHeaders(['Verificação', 'Resultado', 'HTTP', 'Observação']);

        foreach ($results as $result) {
            $table->addRow([$result->label, $result->status, $result->httpCode ?? '-', $result->note]);
        }

        $output->writeln('Site: '.$this->selfTest->baseUrl());
        $table->render();

        $exposed = array_values(array_filter($results, static fn (ProbeResult $r): bool => $r->isExposed()));
        $alert   = !$input->getOption('no-alert');

        if ([] !== $exposed) {
            if ($alert) {
                $this->alerter->alert($this->exposureAlert($exposed));
            }
            $output->writeln(sprintf('<error>%d item(ns) exposto(s).</error>', count($exposed)));

            return self::EXIT_EXPOSED;
        }

        if (!ExposureSelfTest::reachedSite($results)) {
            if ($alert) {
                $this->alerter->alert(new SecurityAlert(
                    'selftest_unreachable',
                    'Autoteste de exposição não conseguiu acessar o site',
                    ['url' => $this->selfTest->baseUrl(), 'erro' => $results[0]->note ?? ''],
                    SecurityAlert::SEVERITY_WARNING
                ));
            }
            $output->writeln('<comment>Não foi possível acessar o site. Confira site_url ou security_selftest_base_url / security_selftest_resolve_ip.</comment>');

            return self::EXIT_UNREACHABLE;
        }

        $output->writeln('<info>Nada exposto.</info>');

        return Command::SUCCESS;
    }

    /**
     * @param ProbeResult[] $exposed
     */
    private function exposureAlert(array $exposed): SecurityAlert
    {
        $details = [];

        foreach ($exposed as $result) {
            $details[$result->label] = $result->note.' ('.$result->url.')';
        }

        $ids = array_map(static fn (ProbeResult $r): string => $r->id, $exposed);
        sort($ids);

        // A chave muda quando aparece uma exposição nova: alerta na hora, sem esperar a janela.
        return new SecurityAlert('exposure', 'Arquivos ou pastas expostos pelo servidor web', $details, SecurityAlert::SEVERITY_CRITICAL, implode(',', $ids));
    }
}

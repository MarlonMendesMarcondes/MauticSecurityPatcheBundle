<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Command;

use MauticPlugin\MauticSecurityPatcheBundle\Alert\SecurityAlerter;
use MauticPlugin\MauticSecurityPatcheBundle\DTO\ScanFinding;
use MauticPlugin\MauticSecurityPatcheBundle\DTO\SecurityAlert;
use MauticPlugin\MauticSecurityPatcheBundle\Scan\PublicPhpScanner;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Varredura de arquivos suspeitos, para rodar no cron (ex.: a cada 15 min).
 *
 * Só lista e alerta: não apaga nem move nada. Saída: 0 = nada encontrado;
 * 1 = arquivos suspeitos (gera alerta).
 */
class ScanCommand extends Command
{
    public const EXIT_FOUND = 1;

    private const ALERT_MAX_ITEMS = 15;

    public function __construct(
        private PublicPhpScanner $scanner,
        private SecurityAlerter $alerter,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->setName('mautic:security:scan')
            ->setDescription('Procura webshells e arquivos executáveis em pastas públicas e logs com PHP injetado.')
            ->addOption('no-alert', null, InputOption::VALUE_NONE, 'Só mostra o resultado, sem gerar alerta.');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $findings = $this->scanner->scan();

        if ([] === $findings) {
            $output->writeln('<info>Nenhum arquivo suspeito.</info>');

            return Command::SUCCESS;
        }

        $table = new Table($output);
        $table->setHeaders(['Arquivo', 'Motivo', 'Modificado (UTC)', 'Bytes']);

        foreach ($findings as $finding) {
            $table->addRow([$finding->path, $finding->reason, gmdate('Y-m-d H:i', $finding->modifiedAt), $finding->size]);
        }

        $table->render();
        $output->writeln(sprintf('<error>%d arquivo(s) suspeito(s).</error> Nada foi apagado: confira cada um e coloque em quarentena.', count($findings)));

        if (!$input->getOption('no-alert')) {
            $this->alerter->alert($this->alertFor($findings));
        }

        return self::EXIT_FOUND;
    }

    /**
     * @param ScanFinding[] $findings
     */
    private function alertFor(array $findings): SecurityAlert
    {
        $details = ['total' => count($findings)];

        foreach (array_slice($findings, 0, self::ALERT_MAX_ITEMS) as $finding) {
            $details[$finding->path] = $finding->reason.' (modificado '.gmdate('Y-m-d H:i', $finding->modifiedAt).' UTC)';
        }

        if (count($findings) > self::ALERT_MAX_ITEMS) {
            $details['...'] = sprintf('mais %d arquivo(s); rode mautic:security:scan para ver todos', count($findings) - self::ALERT_MAX_ITEMS);
        }

        $paths = array_map(static fn (ScanFinding $f): string => $f->path, $findings);

        // A chave muda quando aparece um arquivo novo: alerta na hora. O mesmo
        // conjunto volta a alertar a cada janela enquanto não for resolvido.
        return new SecurityAlert('suspicious_files', 'Arquivos suspeitos no servidor', $details, SecurityAlert::SEVERITY_CRITICAL, sha1(implode("\n", $paths)));
    }
}

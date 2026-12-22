<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Command;

use MauticPlugin\MauticSecurityPatcheBundle\Alert\SecurityAlerter;
use MauticPlugin\MauticSecurityPatcheBundle\DTO\ScanFinding;
use MauticPlugin\MauticSecurityPatcheBundle\DTO\SecurityAlert;
use MauticPlugin\MauticSecurityPatcheBundle\Scan\PublicPhpScanner;
use MauticPlugin\MauticSecurityPatcheBundle\Scan\SystemWritableChecker;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Varredura de arquivos suspeitos, para rodar no cron (ex.: a cada 15 min).
 *
 * Também confere se o usuário do PHP consegue escrever em pastas do sistema
 * (binários, módulos do servidor web, scripts do cron do root): só vale rodando
 * como o usuário do PHP; como root essa parte é pulada com aviso.
 *
 * Só lista e alerta: não apaga nem move nada. Saída: 0 = nada encontrado;
 * 1 = arquivos suspeitos ou pastas do sistema graváveis (gera alerta).
 */
class ScanCommand extends Command
{
    public const EXIT_FOUND = 1;

    private const ALERT_MAX_ITEMS = 15;

    public function __construct(
        private PublicPhpScanner $scanner,
        private SecurityAlerter $alerter,
        private SystemWritableChecker $systemChecker,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->setName('mautic:security:scan')
            ->setDescription('Procura webshells e arquivos executáveis em pastas públicas, logs com PHP injetado e pastas do sistema graváveis pelo usuário do PHP.')
            ->addOption('no-alert', null, InputOption::VALUE_NONE, 'Só mostra o resultado, sem gerar alerta.');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $alert    = !$input->getOption('no-alert');
        $findings = $this->scanner->scan();
        $exit     = Command::SUCCESS;

        if ([] === $findings) {
            $output->writeln('<info>Nenhum arquivo suspeito.</info>');
        } else {
            $this->render($output, $findings);
            $output->writeln(sprintf('<error>%d arquivo(s) suspeito(s).</error> Nada foi apagado: confira cada um e coloque em quarentena.', count($findings)));
            $alert && $this->alerter->alert($this->alertFor($findings));
            $exit = self::EXIT_FOUND;
        }

        if ($this->systemChecker->isPrivileged()) {
            $output->writeln('<comment>Rodando como root: a checagem de pastas do sistema foi pulada. Rode como o usuário do PHP (o do cron).</comment>');

            return $exit;
        }

        $writable = $this->systemChecker->check();

        if ([] === $writable) {
            $output->writeln('<info>Nenhuma pasta do sistema gravável pelo usuário do PHP.</info>');

            return $exit;
        }

        $this->render($output, $writable);
        $output->writeln(sprintf('<error>%d caminho(s) do sistema gravável(is) pelo usuário do PHP.</error> Quem executar código pelo PHP vira root por aqui: devolva o dono para root.', count($writable)));
        $alert && $this->alerter->alert($this->systemAlertFor($writable));

        return self::EXIT_FOUND;
    }

    /**
     * @param ScanFinding[] $findings
     */
    private function render(OutputInterface $output, array $findings): void
    {
        $table = new Table($output);
        $table->setHeaders(['Caminho', 'Motivo', 'Modificado (UTC)', 'Bytes']);

        foreach ($findings as $finding) {
            $table->addRow([$finding->path, $finding->reason, gmdate('Y-m-d H:i', $finding->modifiedAt), $finding->size]);
        }

        $table->render();
    }

    /**
     * @param ScanFinding[] $findings
     */
    private function systemAlertFor(array $findings): SecurityAlert
    {
        $details = ['total' => count($findings)];

        foreach (array_slice($findings, 0, self::ALERT_MAX_ITEMS) as $finding) {
            $details[$finding->path] = $finding->reason;
        }

        if (count($findings) > self::ALERT_MAX_ITEMS) {
            $details['...'] = sprintf('mais %d caminho(s); rode mautic:security:scan como o usuário do PHP para ver todos', count($findings) - self::ALERT_MAX_ITEMS);
        }

        $paths = array_map(static fn (ScanFinding $f): string => $f->path, $findings);

        return new SecurityAlert('system_writable', 'Pastas do sistema graváveis pelo usuário do PHP', $details, SecurityAlert::SEVERITY_CRITICAL, sha1(implode("\n", $paths)));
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

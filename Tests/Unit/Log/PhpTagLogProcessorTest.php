<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Tests\Unit\Log;

use Monolog\Formatter\LineFormatter;
use Monolog\Logger;
use Monolog\LogRecord;
use MauticPlugin\MauticSecurityPatcheBundle\Log\PhpTagLogProcessor;
use PHPUnit\Framework\TestCase;

class PhpTagLogProcessorTest extends TestCase
{
    private const PAYLOAD = '<?php system($_GET["c"]); ?>';

    /**
     * @param array<string, mixed> $context
     * @param array<string, mixed> $extra
     *
     * @return array<string, mixed>|LogRecord
     */
    private function record(string $message, array $context = [], array $extra = []): array|LogRecord
    {
        if (class_exists(LogRecord::class)) {
            return new LogRecord(new \DateTimeImmutable(), 'mautic', \Monolog\Level::Critical, $message, $context, $extra);
        }

        return [
            'message'    => $message,
            'context'    => $context,
            'level'      => Logger::CRITICAL,
            'level_name' => 'CRITICAL',
            'channel'    => 'mautic',
            'datetime'   => new \DateTimeImmutable(),
            'extra'      => $extra,
        ];
    }

    /**
     * Formata como o arquivo de log do Mautic grava a linha.
     *
     * @param array<string, mixed>|LogRecord $record
     */
    private function formatLine(array|LogRecord $record): string
    {
        return (new LineFormatter())->format((new PhpTagLogProcessor())($record));
    }

    public function testMensagemComTagPhpNaoChegaAoLog(): void
    {
        $line = $this->formatLine($this->record('The string '.self::PAYLOAD.' is not a serialized array'));

        $this->assertStringNotContainsString('<?', $line);
        $this->assertStringContainsString('&lt;?php system', $line);
    }

    public function testVariantesDeAberturaSaoNeutralizadas(): void
    {
        $line = $this->formatLine($this->record('a <?= 1 ?> b <? 2 ?> c <?PHP 3 ?>'));

        $this->assertStringNotContainsString('<?', $line);
    }

    public function testExcecaoComTagNaMensagemViraTextoLimpo(): void
    {
        $previous = new \RuntimeException('origem '.self::PAYLOAD);
        $e        = new \InvalidArgumentException('The string '.self::PAYLOAD.' is not a serialized array', 0, $previous);

        $line = $this->formatLine($this->record('Uncaught', ['exception' => $e]));

        $this->assertStringNotContainsString('<?', $line);
        $this->assertStringContainsString('InvalidArgumentException', $line);
        $this->assertStringContainsString('RuntimeException', $line);
    }

    public function testExcecaoLimpaSegueComoObjeto(): void
    {
        $e      = new \RuntimeException('falha comum');
        $result = (new PhpTagLogProcessor())($this->record('erro', ['exception' => $e]));
        $ctx    = $result instanceof LogRecord ? $result->context : $result['context'];

        $this->assertSame($e, $ctx['exception']);
    }

    public function testContextoAninhadoChavesEExtraSaoLimpos(): void
    {
        $line = $this->formatLine($this->record(
            'requisição',
            ['nivel1' => ['nivel2' => ['valor' => self::PAYLOAD]], self::PAYLOAD => 'chave'],
            ['uri' => '/x?d='.self::PAYLOAD]
        ));

        $this->assertStringNotContainsString('<?', $line);
    }

    public function testObjetosComTagSaoLimpos(): void
    {
        $stringable = new class implements \Stringable {
            public function __toString(): string
            {
                return 'texto <?php x(); ?>';
            }
        };
        $plain        = new \stdClass();
        $plain->campo = self::PAYLOAD;

        $line = $this->formatLine($this->record('objetos', ['s' => $stringable, 'p' => $plain]));

        $this->assertStringNotContainsString('<?', $line);
    }

    public function testRegistroSemTagNaoMuda(): void
    {
        $record = $this->record('tudo certo', ['id' => 10, 'nome' => 'Contato <b>'], ['ip' => '10.0.0.1']);

        $this->assertEquals($record, (new PhpTagLogProcessor())($record));
    }
}

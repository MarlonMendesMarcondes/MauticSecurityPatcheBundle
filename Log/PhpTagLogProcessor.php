<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Log;

use Monolog\LogRecord;

/**
 * Tira as tags de abertura do PHP de tudo o que vai para o log.
 *
 * Os logs do Mautic são gravados como .php dentro de var/logs. Se o servidor
 * web servir essa pasta (o OpenLiteSpeed ignora o .htaccess do Mautic), um
 * texto com "<?php" que chegue ao log, por exemplo pela mensagem de uma
 * exceção, vira código executável. Trocar "<?" por "&lt;?" impede isso em
 * qualquer variante de abertura ("<?php", "<?=", "<?").
 *
 * Funciona com o Monolog 2 (registro em array, Mautic 5) e com o Monolog 3
 * (LogRecord, Mautic 7). Por isso não implementa ProcessorInterface, cuja
 * assinatura muda entre as versões: o Monolog aceita qualquer callable.
 */
final class PhpTagLogProcessor
{
    public const OPEN_TAG    = '<?';
    public const REPLACEMENT = '&lt;?';

    private const MAX_DEPTH = 10;

    /**
     * @param array<string, mixed>|LogRecord $record
     *
     * @return array<string, mixed>|LogRecord
     */
    public function __invoke(array|LogRecord $record): array|LogRecord
    {
        if ($record instanceof LogRecord) {
            return $record->with(
                message: self::cleanString($record->message),
                context: self::cleanArray($record->context, 0),
                extra: self::cleanArray($record->extra, 0),
            );
        }

        if (isset($record['message']) && is_string($record['message'])) {
            $record['message'] = self::cleanString($record['message']);
        }

        foreach (['context', 'extra'] as $key) {
            if (isset($record[$key]) && is_array($record[$key])) {
                $record[$key] = self::cleanArray($record[$key], 0);
            }
        }

        return $record;
    }

    public static function cleanString(string $value): string
    {
        if (!str_contains($value, self::OPEN_TAG)) {
            return $value;
        }

        return str_replace(self::OPEN_TAG, self::REPLACEMENT, $value);
    }

    /**
     * @param array<mixed> $values
     *
     * @return array<mixed>
     */
    private static function cleanArray(array $values, int $depth): array
    {
        $clean = [];

        foreach ($values as $key => $value) {
            if (is_string($key)) {
                $key = self::cleanString($key);
            }

            $clean[$key] = self::cleanValue($value, $depth + 1);
        }

        return $clean;
    }

    private static function cleanValue(mixed $value, int $depth): mixed
    {
        if (is_string($value)) {
            return self::cleanString($value);
        }

        if (is_array($value)) {
            return $depth >= self::MAX_DEPTH ? '[array: profundidade máxima]' : self::cleanArray($value, $depth);
        }

        if ($value instanceof \Throwable) {
            return self::isThrowableTainted($value) ? self::describeThrowable($value) : $value;
        }

        if (is_object($value)) {
            return self::cleanObject($value);
        }

        return $value;
    }

    /**
     * Uma exceção limpa segue como objeto, para o formatter manter o formato
     * de sempre. Só a que traz "<?" vira texto, já sem a tag.
     */
    private static function isThrowableTainted(\Throwable $e): bool
    {
        for ($i = 0; null !== $e && $i < self::MAX_DEPTH; ++$i, $e = $e->getPrevious()) {
            if (str_contains($e->getMessage(), self::OPEN_TAG) || str_contains($e->getFile(), self::OPEN_TAG)) {
                return true;
            }
        }

        return false;
    }

    private static function describeThrowable(\Throwable $e): string
    {
        $parts = [];

        for ($i = 0; null !== $e && $i < self::MAX_DEPTH; ++$i, $e = $e->getPrevious()) {
            $parts[] = sprintf(
                '[object] (%s(code: %s): %s at %s:%d)',
                $e::class,
                (string) $e->getCode(),
                self::cleanString($e->getMessage()),
                self::cleanString($e->getFile()),
                $e->getLine()
            );
        }

        return implode(' [previous] ', $parts);
    }

    /**
     * O formatter converte objetos em texto (JSON, __toString ou propriedades).
     * Se essa conversão trouxer "<?", o objeto vira o texto já limpo.
     */
    private static function cleanObject(object $value): mixed
    {
        if ($value instanceof \Stringable) {
            $text = (string) $value;

            return str_contains($text, self::OPEN_TAG) ? self::cleanString($text) : $value;
        }

        $json = json_encode($value instanceof \JsonSerializable ? $value->jsonSerialize() : get_object_vars($value), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PARTIAL_OUTPUT_ON_ERROR);

        if (is_string($json) && str_contains($json, self::OPEN_TAG)) {
            return sprintf('[object] (%s: %s)', $value::class, self::cleanString($json));
        }

        return $value;
    }
}

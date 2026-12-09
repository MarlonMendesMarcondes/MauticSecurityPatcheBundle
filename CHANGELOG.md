# Changelog

## 0.1.0

- Log sem tag PHP: processor do Monolog troca `<?` por `&lt;?` em mensagem,
  contexto, extra, exceções e objetos, em todos os canais de log. Impede que
  um log gravado como `.php` vire código executável quando o servidor web
  serve a pasta `var/logs`.

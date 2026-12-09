# Changelog

## 0.3.0

- Canal de alertas: cada alerta vai para o log do Mautic, vira notificação
  para todos os admins ativos e, se `security_alert_webhook_url` estiver
  configurado, um POST JSON (com o header `X-Mautic-Security-Token`, se houver
  token). O mesmo alerta sai no máximo uma vez por janela
  (`security_alert_throttle_minutes`, padrão 360); o log registra todos.
- Upload recusado passa a gerar alerta, agrupado por IP.
- Comando `mautic:security:test-alert` para testar os canais.

## 0.2.0

- Upload sem PHP: todo arquivo enviado ao Mautic, em qualquer rota (editor
  GrapesJS, editor de e-mail, ativos, API de arquivos, formulários públicos),
  é conferido antes do controller. Recusa (HTTP 415) extensão executável em
  qualquer parte do nome (`x.php`, `x.php.jpg`, `x.PhP`), `.htaccess` e
  `.user.ini`, e conteúdo com `<?php` mesmo em imagem. Cada recusa vai para o
  log do Mautic com motivo, arquivo, rota e IP.

## 0.1.0

- Log sem tag PHP: processor do Monolog troca `<?` por `&lt;?` em mensagem,
  contexto, extra, exceções e objetos, em todos os canais de log. Impede que
  um log gravado como `.php` vire código executável quando o servidor web
  serve a pasta `var/logs`.

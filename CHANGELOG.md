# Changelog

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

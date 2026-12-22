# Changelog

## 0.9.0

- `mautic:security:scan` confere pastas do sistema graváveis pelo usuário do
  PHP (fase 9): binários, bibliotecas, `/etc` (cron, systemd, sudoers, pam,
  ssh), `/root`, pastas do OpenLiteSpeed fora dos sites e arquivos
  executados como root pelo cron e pelo systemd. Alerta crítico
  `system_writable`, com orientação no e-mail. Como root, a checagem é
  pulada com aviso.
- ROADMAP: fases 10 a 12 (contexto no alerta de upload, upload só em rotas
  que recebem arquivo, sinal de varredura para o fail2ban).

## 0.8.1

- E-mail de alerta formatado: HTML com faixa de severidade (Crítico/Atenção),
  detalhes em tabela, orientação de "o que fazer" por tipo de alerta e
  versão em texto puro junto. Todo dado do atacante continua escapado.
- Data e hora no fuso da instância (`default_timezone`), em vez de UTC. O
  webhook ganha `data_hora_local` (o `data_hora` segue em UTC).
- O link da instância fica num botão "Abrir o Mautic": o rastreamento de
  cliques do envio reescreve links e deixava a URL ilegível no corpo.

## 0.8.0

- Responsável pela instância: card do plugin na página de Plugins com o
  campo "E-mail do responsável" (vários separados por vírgula, cada um
  validado). Os alertas vão só para esse responsável: e-mail em texto puro
  pelo mailer da instância e sino para o usuário com o mesmo e-mail. Antes,
  todo admin ativo recebia a notificação.
- Parâmetros: sai `security_alert_notify_admins`; entram
  `security_alert_email` (e-mails extras) e `security_alert_notify_bell`.
- `mautic:security:test-alert` mostra o resultado do sino, do webhook e do
  e-mail.

## 0.7.2

- Conferência de admins: na primeira conferência, admin com autor
  (`users.created_by_user`, preenchido pelo Mautic na criação pela tela ou
  pela API) não é apontado. A limpeza de manutenção do Mautic apaga o
  `audit_log` antigo (30 dias em produção), e admins criados pela API em
  outubro eram apontados por engano. Nas conferências seguintes o
  `audit_log` recente continua sendo exigido.

## 0.7.1

- Varredura: corrige falsos positivos encontrados na primeira instalação em
  produção. Pula o cache do Twig (`var/tmp/twig`, milhares de `.php`
  compilados); aceita na raiz os arquivos de desenvolvimento do pacote do
  Mautic (`ecs.php`, `rector-older-symfony.php`, `phpstan-bootstrap.php`);
  `.htaccess` só é apontado se liberar execução (os do Mautic têm
  `deny from all`); `php.ini` só fora de `vendor/`.

## 0.7.0

- Conferência de admins (`mautic:security:admins`, para o cron): compara os
  admins ativos com a última lista. Admin novo sem registro no `audit_log`
  (inserido ou promovido direto no banco) gera alerta crítico; admin novo
  criado pela tela gera aviso com quem criou e o IP; hash de senha de admin
  alterado gera aviso. Na primeira conferência, alerta os admins dos
  últimos 90 dias sem registro de criação. Parâmetro
  `security_admin_watch_ignore` para contas de integração criadas por script.

## 0.6.0

- SessionGuard: no login, grava fora do armazenamento de sessões do PHP qual
  usuário entrou em cada sessão. Se numa requisição o usuário da sessão for
  outro (arquivo de sessão editado para virar um admin), derruba a sessão,
  manda para o login (401 em AJAX) e gera alerta. Sessão aberta antes do
  plugin é vinculada na primeira requisição, ou derrubada com
  `security_session_strict = true`. Desligável com
  `security_session_guard = false`.

## 0.5.0

- Varredura de arquivos suspeitos (`mautic:security:scan`, para o cron):
  arquivo executável em `media/`, `themes/`, `translations/` e `var/` (fora do
  cache); `.php` na raiz que não seja do Mautic; `.user.ini`/`php.ini` em
  qualquer lugar da raiz pública; `.htaccess` em pasta de conteúdo que libere
  execução (os que o Mautic distribui são aceitos enquanto não forem
  alterados); nas pastas de log, `.php` que não seja log e log com código PHP
  injetado. Só lista e alerta, não apaga nada. Parâmetro
  `security_scan_ignore` para exceções conferidas à mão.
- Correção: na extensão dupla, só a família PHP conta no meio do nome
  (`x.php.jpg`). `elfinder.pl.js` (tradução polonesa que vem com o Mautic) e
  `relatorio.inc.pdf` eram recusados no upload.

## 0.4.0

- Autoteste de exposição (`mautic:security:selftest`, para o cron): pede ao
  próprio site, pela URL pública, `.env`, `.env.local`, `.env.prod.local`,
  `.git/HEAD`, `.git/config`, `config/local.php` e `app/config/local.php`
  (exposto só se o conteúdo bater com o do arquivo), e cria um `.php`
  temporário em `var/logs`, `media/files` e `media/images` para ver se o
  servidor executa PHP ali (no log, servir como texto também conta). Gera
  alerta se algo estiver exposto ou se o site não responder.
- Parâmetros `security_selftest_base_url` e `security_selftest_resolve_ip`
  para servidores que não alcançam o próprio domínio.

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

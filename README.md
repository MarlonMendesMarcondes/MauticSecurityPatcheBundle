# Mautic Security Patche

Proteções contra execução de código no servidor e detecção de invasão para o
Mautic 5 (preparado para o 7). Fases e planos em [ROADMAP.md](ROADMAP.md).

## O que já faz

**Log sem tag PHP.** Os logs do Mautic são arquivos `.php` em `var/logs`. Se o
servidor web servir essa pasta, um texto com `<?php` que chegue ao log (por
exemplo, na mensagem de uma exceção causada por um parâmetro da URL) vira
código executável. O plugin troca `<?` por `&lt;?` em tudo o que é gravado no
log, em todos os canais.

**Upload sem PHP.** Todo arquivo enviado ao Mautic, em qualquer rota, é
conferido antes de chegar ao controller, inclusive em formulários públicos. O
gerenciador de arquivos do GrapesJS, por exemplo, grava qualquer arquivo sem
checar a extensão. O plugin recusa com HTTP 415:

- extensão executável no fim do nome (`x.php`, `x.PhP`, `.phtml`, `.phar`,
  `.sh` etc.) ou da família PHP no meio (`x.php.jpg`);
- `.htaccess`, `.user.ini` e afins;
- conteúdo com `<?php`, mesmo com extensão de imagem.

Cada recusa gera um alerta (ver abaixo) com motivo, arquivo, rota e IP.

**Alertas.** Todo alerta é gravado no log do Mautic. Fora da janela de
repetição, também avisa **só o responsável pela instância**: o e-mail
informado no card do plugin (Configurações → Plugins → Mautic Security
Patche). Ele recebe um e-mail (HTML com a hora no fuso da instância), enviado pelo mailer da
própria instância, e uma notificação no sino se tiver usuário com esse
e-mail na instância. Os outros admins nunca são avisados, para o alerta não
virar alarme geral. Sem responsável no card, fica só o log. Se configurado,
também sai um POST JSON no webhook:

```json
{
  "instancia": "https://mkt.exemplo.com.br",
  "servidor": "hostname",
  "tipo": "upload_blocked",
  "severidade": "critical",
  "titulo": "Upload de arquivo executável recusado",
  "detalhes": {"motivo": "extensão executável (.php)", "arquivo": "shell.php", "rota": "/s/grapesjsbuilder/upload", "ip": "203.0.113.10"},
  "data_hora": "2026-12-09T00:43:18Z",
  "plugin": "MauticSecurityPatcheBundle 0.3.0"
}
```

Os `detalhes` trazem dados enviados pelo atacante (nome de arquivo, rota).
Na notificação do Mautic eles são escapados; quem consumir o webhook deve
tratá-los como texto, nunca como HTML.

**Autoteste de exposição.** O comando `mautic:security:selftest` pede ao
próprio site, pela URL pública, o que nunca deveria ser servido:

- `.env`, `.env.local`, `.env.prod.local`, `.git/HEAD`, `.git/config`,
  `config/local.php`, `app/config/local.php` (conta como exposto só se o
  conteúdo bater com o do arquivo, não a página 404 do Mautic);
- um `.php` temporário e inofensivo criado em `var/logs`, `media/files` e
  `media/images` e apagado logo depois: se executar, o servidor roda PHP na
  pasta. No log, ser servido como texto também é exposição.

Se algo estiver exposto, gera um alerta (a chave muda quando aparece uma
exposição nova, então ela não espera a janela de repetição). Se o site não
responder, gera um aviso. Saída: `0` nada exposto, `1` exposto, `2` site
inacessível. Para o cron, a cada hora:

    0 * * * * php /caminho/bin/console mautic:security:selftest

**Varredura de arquivos suspeitos.** O comando `mautic:security:scan` procura
no disco o que um invasor deixa para trás:

- arquivo executável em `media/`, `themes/`, `translations/` e `var/` (fora
  dos caches `var/cache` e `var/tmp/twig`);
- `.php` na raiz que não seja do Mautic (`index.php`, `autoload.php` e os
  arquivos de desenvolvimento do pacote, como `ecs.php`);
- `.user.ini` em qualquer lugar da raiz pública e `php.ini` fora de `vendor/`;
- `.htaccess` em pasta de conteúdo que libere execução (os do Mautic, com
  `deny from all` ou que desligam o PHP, não são apontados);
- nas pastas de log: `.php` que não seja log do Mautic e **log com código PHP
  injetado** (logs gravados antes deste plugin continuam executáveis se o
  servidor web servir a pasta).

Não apaga nem move nada: lista, alerta e sai com `1`. Não confere `app/`,
`plugins/`, `vendor/`, `bin/` nem `config/`. Para o cron, a cada 15 minutos:

    */15 * * * * php /caminho/bin/console mautic:security:scan

**Pastas do sistema graváveis.** O mesmo `mautic:security:scan` confere o
que o usuário do PHP consegue escrever fora do Mautic: pastas de binários e
de bibliotecas (e cada arquivo delas), `/etc` (cron, systemd, sudoers, pam,
ssh), `/root`, as pastas do OpenLiteSpeed fora dos sites (`bin`, `conf`,
`modules`, `lsns`, `fcgi-bin`, `admin`, `lsphp*`) e todo arquivo que o cron
ou o systemd executam como root. Qualquer um desses gravável é um caminho
direto para root a partir de uma falha no PHP, por isso gera alerta crítico
(`system_writable`). O teste usa o próprio usuário do processo: só vale
rodando como o usuário do PHP (o do cron). Rodando como root, essa parte é
pulada com aviso. Caminhos em `security_scan_ignore` ficam de fora.

**SessionGuard.** No login, o plugin grava, fora do armazenamento de sessões
do PHP, qual usuário entrou em cada sessão. Se o usuário da sessão mudar sem
um novo login (alguém com acesso ao servidor editou o arquivo de sessão para
virar um admin), a sessão é derrubada, a pessoa volta para o login e sai um
alerta com o usuário da sessão, quem de fato fez login, IP e navegador.

Sessões abertas antes da instalação são vinculadas na primeira requisição.
Com `security_session_strict = true`, elas são derrubadas (todos fazem login
de novo uma vez). Não cobre cookie "lembrar de mim" forjado com a
`rememberme_key` vazada: isso só se resolve trocando a chave e as senhas.

**Conferência de admins.** O comando `mautic:security:admins` compara os
admins ativos com a última lista conhecida (guardada em
`var/security-patche/admins.json`, só com uma impressão digital do hash):

- admin novo **sem registro no `audit_log`** (criação ou alteração do usuário
  ou do perfil desde a última conferência) = inserido ou promovido direto no
  banco: **alerta crítico**, saída `1`;
- admin novo criado pela tela: aviso, com quem criou e o IP;
- hash da senha de um admin mudou: aviso. O Mautic não registra troca de
  senha no `audit_log`, então redefinição legítima também gera esse aviso.

Na primeira conferência, alerta os admins adicionados nos últimos 90 dias sem
autor (`created_by`, preenchido pelo Mautic na criação pela tela ou pela API)
e sem registro de criação no `audit_log`. Para o cron, a cada 15 minutos:

    */15 * * * * php /caminho/bin/console mautic:security:admins

Contas de integração criadas por script (sem registro no `audit_log`) entram
em `security_admin_watch_ignore`.

O plugin não substitui a regra no servidor web que bloqueia `var/`, `.env`,
`.git` e PHP em `media/`. Ele é uma segunda barreira.

## Instalação

1. Copie a pasta para `plugins/MauticSecurityPatcheBundle`.
2. `php bin/console cache:clear`
3. `php bin/console mautic:plugins:reload`
4. Em Configurações → Plugins, abra **Mautic Security Patche**, informe o
   e-mail do responsável (vários separados por vírgula) e publique.

Configuração (em `config/local.php`, todas opcionais):

| Parâmetro | Padrão | O quê |
|---|---|---|
| `security_alert_webhook_url` | vazio | URL (http/https) que recebe os alertas em JSON. Vazio = só log e notificação. |
| `security_alert_webhook_token` | vazio | Enviado no header `X-Mautic-Security-Token` para o webhook conferir a origem. |
| `security_alert_throttle_minutes` | `360` | Mesmo alerta (tipo + chave, ex.: upload do mesmo IP) sai no máximo uma vez nesse intervalo. `0` = sem limite. |
| `security_alert_email` | `[]` | E-mails extras, além do responsável do card (ex.: caixa da equipe de segurança). |
| `security_alert_notify_bell` | `true` | `false` = o responsável recebe só o e-mail, sem notificação no sino. |
| `security_session_guard` | `true` | Liga o SessionGuard. |
| `security_session_strict` | `false` | `true` = sessão sem vínculo (aberta antes do plugin) também é derrubada. |
| `security_admin_watch_ignore` | `[]` | Usuários que a conferência de admins ignora (ex.: contas de integração criadas por script). |
| `security_selftest_base_url` | vazio | URL que o autoteste usa. Vazio = `site_url`. |
| `security_scan_ignore` | `[]` | Caminhos, relativos à raiz do Mautic, que a varredura não aponta (exceção conferida à mão). |
| `security_selftest_resolve_ip` | vazio | IP para onde o autoteste resolve o host (ex.: `127.0.0.1`), quando o servidor não alcança o próprio domínio. |

Depois de mudar, limpe o cache e teste os canais:

    php bin/console mautic:security:test-alert

O estado da janela de repetição e os vínculos de sessão ficam em
`var/security-patche/`, fora do cache.

**Para remover ou renomear o plugin**, apague `var/cache/prod` à mão antes de
reconstruir o cache (`cache:warmup`). O container compilado guarda o
processor de log, e o `cache:clear` falha ao carregar um container que aponta
para uma classe que não existe mais. Enquanto isso, o site fica fora do ar.

## Desenvolvimento

Testes (dentro do container):

    docker exec -w /var/www/html/docroot/plugins/MauticSecurityPatcheBundle mautic_app php /tmp/phpunit.phar


# Roadmap — MauticSecurityPatcheBundle

Objetivo: dificultar a execução de código no servidor a partir do Mautic e,
quando alguma proteção falhar, avisar rápido.

O plugin só enxerga as requisições que passam pelo `index.php`. Um arquivo
`.php` aberto direto pelo servidor web (log, webshell em `media/`) não passa
pelo Mautic. Por isso as fases atacam o que torna esse acesso perigoso e
detectam quando ele acontece. A regra no servidor web continua obrigatória.

Um atacante que já executa código consegue desligar o plugin. As fases de
detecção servem para encurtar o tempo até alguém perceber, não para impedir
quem já está dentro.

## Fases

| Fase | O quê | Tipo | Status |
|---|---|---|---|
| 1 | Log sem tag PHP | impede | ✅ feito (0.1.0) |
| 2 | Upload sem PHP (todas as rotas, inclusive formulários) | impede | ✅ feito (0.2.0) |
| 3 | Canal de alertas (notificação no Mautic + webhook) | base das fases 4 a 7 | ✅ feito (0.3.0) |
| 4 | Autoteste de exposição | detecta | ✅ feito (0.4.0) |
| 5 | Varredura de PHP em pastas públicas | detecta | ✅ feito (0.5.0) |
| 6 | Vínculo de sessão (SessionGuard) | detecta e bloqueia | ✅ feito (0.6.0) |
| 7 | Admin criado fora da tela | detecta | ✅ feito (0.7.0) |
| 8 | Integridade do código (app/, plugins/, vendor/) | detecta | 💡 ideia |
| 9 | Pastas do sistema graváveis pelo usuário do PHP | detecta | ✅ feito (0.9.0) |
| 10 | Alerta de upload com contexto (anônimo/logado, rota existe, volume do IP) | reduz alarme falso | 💡 ideia |
| 11 | Upload só nas rotas que recebem arquivo | impede | 💡 ideia |
| 12 | Sinal de varredura para o fail2ban | bloqueia | 💡 ideia |

### Fase 1 — Log sem tag PHP ✅

- `Log/PhpTagLogProcessor`: processor do Monolog em todos os canais. Troca
  `<?` por `&lt;?` na mensagem, no contexto (inclusive chaves e níveis
  aninhados), no `extra`, em exceções e em objetos.
- Compatível com Monolog 2 (Mautic 5) e Monolog 3 (Mautic 7).
- Teste real: `mtracking.gif?d=<base64 de "<?php ...">` grava a exceção com
  `&lt;?php` e nenhum `<?` na linha.

### Fase 2 — Upload sem PHP ✅

- `EventListener/UploadGuardSubscriber`: `kernel.request` com prioridade 512,
  antes do roteamento e do firewall. Confere todos os arquivos da requisição,
  em qualquer rota e em qualquer nível do formulário.
- `Upload/UploadInspector`: recusa extensão executável em qualquer parte do
  nome, nomes de configuração do servidor e conteúdo com `<?php`. Não procura
  `<?=` nem `<?` no conteúdo, porque aparecem por acaso em imagens e em todo
  SVG/XML.
- Recusa com HTTP 415 (JSON em AJAX e API), apaga o temporário e registra no
  log do Mautic.
- Achado: o upload do GrapesJS (`/s/grapesjsbuilder/upload`) não confere a
  extensão. O do editor de e-mail confere o tipo pelo conteúdo, mas mantém a
  extensão original, então um GIF com PHP e nome `.php` passava.
- Teste real: `shell.php` e `foto.gif` com PHP recusados no GrapesJS, no
  editor de e-mail e em formulário público; `ok.png` segue o fluxo normal.

### Fase 3 — Canal de alertas ✅

- `Alert/SecurityAlerter`: log sempre; fora da janela, notificação para cada
  admin ativo (`Alert/AdminRecipients`) e POST JSON no webhook configurado
  (timeout de 5 s, sem seguir redirecionamento, só http/https). Falha de um
  canal não derruba os outros nem a requisição que gerou o alerta.
- `Alert/AlertThrottle`: janela de repetição por tipo + chave, em
  `var/security-patche/alerts-sent.json` (fora do cache, com trava de arquivo).
- Dados do atacante são escapados na notificação. O `strict_html` do Mautic
  remove `<br>`, `<p>` e `<div>`, por isso as linhas são separadas por ` · `.
- O guarda de upload carrega o alerta sob demanda (service locator), para não
  montar o modelo de notificação em toda requisição.
- Comando `mautic:security:test-alert`.
- Teste real: comando de teste chegou ao webhook com token; dois uploads de
  `<img src=x onerror=alert(1)>.php` do mesmo IP geraram um webhook e uma
  notificação por admin (o segundo foi agrupado), com o nome escapado.
- 0.8.0: avisar todo admin virava alarme geral. Agora vai só para o
  responsável informado no card do plugin (`Integration/`,
  `Form/Type/ConfigFeaturesType`, `Alert/ResponsibleContacts`): e-mail pelo
  mailer da instância e sino só para o usuário com esse e-mail
  (`AdminRecipients::findByEmails`). Teste real: card abre em
  Configurações → Plugins com o valor salvo, e-mail inválido é recusado, o
  `test-alert` notificou só o usuário do e-mail informado.

### Fase 4 — Autoteste de exposição ✅

- `SelfTest/ExposureSelfTest` + comando `mautic:security:selftest` (cron).
- Arquivos sensíveis: exposto só se o conteúdo bater com o do arquivo
  (variáveis de ambiente, `ref:` do git, `[core]`, `$parameters`). A página
  404 do Mautic respondendo 200 não gera falso positivo.
- Pastas graváveis pelo PHP: cria `msec-selftest-<aleatório>.php`, pede pela
  URL e apaga no `finally`. O marcador só aparece inteiro se o PHP executar.
  Pasta fora da raiz pública (layout `docroot/`) é ignorada.
- Sem seguir redirecionamento, timeout de 10 s, `resolve` opcional para
  servidores que não alcançam o próprio domínio.
- Alerta `exposure` com chave = itens expostos (exposição nova alerta na
  hora); alerta `selftest_unreachable` se nada respondeu.
- Teste real: Mautic local com Apache = tudo ok (403/404); com PHP liberado em
  `media/files` (simulando o OpenLiteSpeed) = "o servidor executa PHP nesta
  pasta", saída 1, alerta para os admins, segunda rodada agrupada; nenhum
  arquivo de teste ficou para trás.

### Fase 5 — Varredura de PHP em pastas públicas ✅

- `Scan/PublicPhpScanner` + comando `mautic:security:scan` (cron).
- Uma passada pela raiz pública (pula `var/cache`, `node_modules`, `.git` e
  links): executável em `media/`, `themes/`, `translations/`, `var/`; `.php`
  na raiz fora de `index.php`/`autoload.php`/`index_dev.php`/`upgrade.php`;
  `.user.ini`/`php.ini` em qualquer pasta; `.htaccess` de pasta de conteúdo
  que libere execução.
- Pastas de log (`log_path` e `kernel.logs_dir`, dentro ou fora da raiz):
  `.php` que não seja log e log com `<?php`/`<?=` (envenenado antes da fase 1).
- Arquivo do autoteste (`msec-selftest-*.php`) só é ignorado nos primeiros
  2 minutos.
- Alerta com chave = conjunto de arquivos: arquivo novo alerta na hora; o
  mesmo conjunto volta a alertar a cada janela enquanto não for resolvido.
- `Scan/PhpTagDetector` passou a ser usado também pelo guarda de upload.
- 0.7.1, primeira instalação em produção: 27.941 achados falsos. Cache do
  Twig em `var/tmp/twig` (27.935), arquivos de desenvolvimento do pacote na
  raiz, `.htaccess` com `deny from all` e `php.ini` de Docker em `vendor/`.
  Regras ajustadas; um webshell escondido em `var/tmp/twig` passa a não ser
  visto (a pasta não é servida com o hardening).
- Achado no teste real: `media/bundles/fmelfinder/js/i18n/elfinder.pl.js`
  (polonês) era apontado; a regra de extensão dupla passou a olhar só a
  família PHP no meio do nome, o que corrigiu também o upload.
- Teste real: Mautic local limpo = nada; com `fwd.php`, `shell.php.jpg`,
  `.user.ini`, `zz_probe.php` e `.htaccess` com `AddHandler` plantados = todos
  apontados; o log com a injeção feita antes do plugin = "log com código PHP
  injetado". Varredura completa em 0,7 s.

### Fase 6 — Vínculo de sessão (SessionGuard) ✅

- `Session/SessionBindingStore`: um arquivo por sessão em
  `var/security-patche/sessions/`, nome = sha256 do id (o id não fica no
  disco), conteúdo = id do usuário, permissão 0600. Coleta de lixo de
  vínculos sem uso há 7 dias (ou `session.gc_maxlifetime`, o maior).
- `EventListener/SessionGuardSubscriber`: grava no `security.interactive_login`
  (formulário, SAML, lembrar de mim), apaga no logout e confere em
  `kernel.request` com prioridade 7, logo depois do firewall.
- Usuário da sessão diferente do vínculo: apaga o vínculo, zera o token,
  invalida a sessão, redireciona para `/s/login` (401 JSON em AJAX) e gera o
  alerta `session_user_swap`.
- Sem vínculo: vincula na primeira requisição; em modo estrito, derruba.
- Fato verificado no Mautic 5.2.8: o token na sessão guarda id, usuário e
  hash da senha, e `User::isEqualTo` compara com o banco. Por isso trocar a
  senha derruba as sessões do usuário, e por isso o invasor precisou copiar o
  hash da vítima para dentro da sessão. A `secret_key` não afeta sessões.
- Fora do alcance: cookie "lembrar de mim" forjado com a `rememberme_key`
  vazada gera um login "legítimo" (o vínculo nasce com a vítima).
- Teste real, reproduzindo o `forge_sess2` do invasor (login como admin
  temporário, edição do arquivo de sessão com id, usuário e hash de outro
  admin): sem o SessionGuard o dashboard abriu como a vítima; com ele, 302
  para o login, log crítico e notificação para os admins.

### Fase 7 — Admin criado fora da tela ✅

- `Admin/AdminDirectory` (DBAL direto, respeita `MAUTIC_TABLE_PREFIX`) +
  `Admin/AdminWatch` + comando `mautic:security:admins` (cron).
- Admin novo sem `audit_log` de criação/alteração do usuário ou do perfil
  desde a última conferência: `admin_added_outside_ui` (crítico).
- Admin novo com registro: `admin_added` (aviso, com autor e IP).
- Impressão digital do hash mudou: `admin_password_changed` (aviso). Fato
  verificado: `User::setPassword` não marca alteração, então redefinição de
  senha pela tela não entra no `audit_log` e não dá para separar do banco.
- Primeira conferência: grava a lista e alerta admins dos últimos 90 dias sem
  nenhum registro de criação (pegaria o `pentest`, criado em 30/10).
- 0.7.2, primeira instalação em produção: o `audit_log` só guardava 30 dias
  (limpeza de manutenção) e 3 admins criados pela API em outubro foram
  apontados. Na primeira conferência passa a valer também o
  `users.created_by_user` (vazio num INSERT direto, como o do `pentest`).
- Estado em `var/security-patche/admins.json` (0600), só com os 16 primeiros
  caracteres do sha256 do hash.
- Teste real: admin inserido por SQL = crítico, saída 1; admin com
  `audit_log` de criação = aviso com autor e IP; hash alterado = aviso;
  rodada seguinte sem mudança = nada; primeira conferência com intruso
  recente = crítico.

### Fase 8 — Integridade do código (ideia)

- Lista de referência (hash) de `app/`, `plugins/` e `vendor/` gerada no
  deploy; alerta quando um arquivo muda ou aparece fora de um deploy.
- Pega webshell escondido em código legítimo, que a fase 5 não olha.

### Fase 9 — Pastas do sistema graváveis pelo usuário do PHP ✅

Origem: em produção, um `chown -R nobody:nogroup .` colado numa sequência de
deploy com `cd` relativos rodou fora da instância e deixou de dono nobody
`/usr/sbin` (sshd, ufw...), boa parte de `/usr/lib`, `/usr/share` e
`/usr/libexec` em um servidor, e `/usr/local/lsws` (módulos `.so` que o
servidor web carrega como root) em outro. Quem executasse código pelo PHP
viraria root trocando um desses arquivos. Só foi percebido semanas depois,
investigando outro alerta.

- `Scan/SystemWritableChecker`, chamado pelo `mautic:security:scan`: testa
  com `is_writable()`, no próprio usuário do processo (o cron roda como o
  usuário do PHP), pastas de binários, bibliotecas, `/etc` (cron, systemd,
  sudoers, pam, ssh), `/root` e as pastas do OpenLiteSpeed fora dos sites
  (`bin`, `conf`, `modules`, `lsns`, `fcgi-bin`, `admin`, `lsphp*`).
- Em pastas de binários e bibliotecas confere também cada arquivo (dono
  errado em arquivo com a pasta certa). Um achado por pasta, com a contagem e
  exemplos.
- Lê `/etc/crontab`, `/etc/cron.d/*` e as units de `/etc/systemd/system`:
  arquivo executado como root e gravável pelo usuário do PHP é apontado
  (inclusive `bin/console` do Mautic rodado pelo cron do root).
- Como root tudo é gravável: a checagem é pulada e o comando avisa.
- Alerta `system_writable` (crítico), separado do `suspicious_files`.
- Teste real: como o usuário do PHP, zero achados em servidores corretos e,
  no servidor afetado, scripts do `open-iscsi` executados pelo systemd como
  root, `/usr/libexec` e `/usr/share` — restos do mesmo `chown` que não
  tinham sido vistos na correção manual.

### Fase 10 — Alerta de upload com contexto (ideia)

- Um upload recusado chegou como crítico, e só cruzando logs deu para ver que
  era um scanner automático (Nuclei) mandando `agent.py` para uma rota que
  nem existe no Mautic.
- Incluir no alerta: anônimo ou usuário logado (e qual), se a rota existe,
  quantas requisições o IP fez na última hora (contador em cache),
  User-Agent e Host.
- Severidade pelo contexto: usuário logado em rota real = crítico; anônimo em
  rota inexistente = aviso "varredura automática, upload barrado".

### Fase 11 — Upload só nas rotas que recebem arquivo (ideia)

- O mesmo scanner mandou anexos com extensão comum para rotas públicas que
  não recebem arquivo; passaram pela fase 2 e geraram erros
  `Serialization of UploadedFile` no Mautic.
- Lista de rotas que aceitam upload (GrapesJS, editor de e-mail, assets,
  envio de formulário com campo de arquivo, API, uploads de plugins);
  qualquer outra rota com arquivo é recusada antes do roteamento.
- Começar em modo só-registro para montar a lista sem quebrar plugin.

### Fase 12 — Sinal de varredura para o fail2ban (ideia)

- Marcas claras de scanner (payload `oast.*`/`interact.sh`, `/nuclei.svg`,
  sequência de 404 do mesmo IP) viram uma linha em formato fixo no log.
- Uma jail do fail2ban lê essa linha e bloqueia o IP, no mesmo modelo da
  jail da API já usada em produção. O plugin continua sem mexer no firewall.

## Como testar cada fase

1. Testes unitários no container:
   `docker exec -w /var/www/html/docroot/plugins/MauticSecurityPatcheBundle mautic_app php /tmp/phpunit.phar`
2. Teste real no Mautic local, reproduzindo o ataque daquela fase.
3. Só depois disso, uma instância de produção, e então as demais.

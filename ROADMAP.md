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
| 5 | Varredura de PHP em pastas públicas | detecta | ⏳ próxima |
| 6 | Vínculo de sessão (SessionGuard) | detecta e bloqueia | 📋 planejada |
| 7 | Admin criado fora da tela | detecta | 📋 planejada |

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

### Fase 5 — Varredura de PHP em pastas públicas

- Comando `mautic:security:scan`, para rodar no cron.
- Alerta para `.php` em `media/`, em `var/` (fora do cache do Twig e do
  Symfony) e na raiz, fora dos arquivos do Mautic.
- Guarda o que já foi visto para alertar só os arquivos novos.

### Fase 6 — Vínculo de sessão (SessionGuard)

- No login, grava numa tabela do plugin qual usuário é dono da sessão.
- Em cada requisição autenticada, se o usuário da sessão não for o dono
  gravado, derruba a sessão e alerta.
- Barra a troca de usuário feita editando o arquivo de sessão.

### Fase 7 — Admin criado fora da tela

- Comando no cron compara os admins atuais com a última lista conhecida.
- Admin novo sem criação registrada pelo Mautic (audit log) gera alerta.
- Pega usuário inserido direto no banco.

## Como testar cada fase

1. Testes unitários no container:
   `docker exec -w /var/www/html/docroot/plugins/MauticSecurityPatcheBundle mautic_app php /tmp/phpunit.phar`
2. Teste real no Mautic local, reproduzindo o ataque daquela fase.
3. Só depois disso, uma instância de produção, e então as demais.

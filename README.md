# DEXX Agente SOC 🛡️

**Um funcionário digital de defesa: recebe o alerta, cruza as ferramentas,
prioriza e entrega relatório com evidência — sem agir sozinho onde não deve.**

Agente de cibersegurança **defensivo** em Python, custo zero, sem API paga.
Arquitetura nos padrões públicos de agente pessoal: orquestrador que delega
a ferramentas com permissão declarada, aprovação humana para ação externa,
memória mínima e auditoria hash-chain de tudo que foi feito.

> Construído por Daniel Medeiros ([@dexx.offsec](https://www.instagram.com/dexx.offsec/)),
> criador do GlobalSOC, DEXX Hunt e Verificador de Golpe.

## Duas frentes, um repositório

1. **SOC defensivo** — detectar, priorizar, mitigar (0.1.0).
2. **OffSec autorizado** — varredura sincronizada com Kali Linux, somente
   com autorização escrita, escopo, janela e aprovação humana (0.2.0).
3. **Rastreio de abertura** — pixel 1x1 transparente e consentido, com
   registro minimizado (0.2.1).
4. **Comando único + voz local** — `iniciar` e `voz` governados (0.3.0).
5. **Perfis web** — TLS, HTTP e DNS/e-mail governados (0.3.1).
6. **Especialista autônoma** — agenda, coleta, compara antes/depois,
   memória por cliente, GlobalSOC local, microfone opcional e relatório
   assinado por hash (0.5.0).
7. **Logs + GlobalSOC ao vivo** — varredura de logs locais com alertas
   (força bruta SSH/RDP, sucesso após falhas, usuário novo, sudo,
   serviço/porta, erro TLS), **monitoramento de logs em tempo real**
   (`logs --tempo-real`, alerta na hora), consulta à API local do
   GlobalSOC rodando, **acesso web em tempo real** (access/error.log
   Apache/Nginx, cada acesso na tela), **painel visual local HTML**,
   **alerta no celular via webhook** e **coleta autorizada de log de
   outra máquina via SCP/arquivo** (0.5.0).
8. **Ingestão SIEM/EDR** — alertas exportados (JSON/JSONL, Wazuh, CEF,
   syslog, Defender/Sysmon texto) normalizados e triados com detecção
   explicável, governança igual à de `logs` (0.5.0).
9. **Catálogo governado de ferramentas Kali** — inventário local por
   categoria (descoberta a forense/relatorio), só presença no PATH +
   versão por argv fixo seguro; nada executa contra alvo (0.5.0).
10. **Dashboard SOC visual** — central local com risco, alertas,
    acessos linha a linha, SIEM/EDR, catálogo, antes/depois e
    **todos os comandos em cards copy-paste**; snapshot HTML ou
    servidor só localhost ao vivo (0.5.0).

## O que ele faz (SOC defensivo)

| Ferramenta | Permissão | O que entrega |
|---|---|---|
| **Verificador** | leitura local | Score 0–100 e motivos em pt-BR para link/mensagem/Pix suspeito (encurtador, IP, imitação de marca, urgência) |
| **Threat Intel** | leitura local | Priorização de CVE por CVSS + EPSS + KEV (padrão GlobalSOC) |
| **Hunt** | **externa — exige aprovação** | Plano de consulta à pegada pública de username (catálogo DEXX Hunt, 773 sites) |

E o orquestrador que amarra tudo:

- **Anti prompt-injection** — conteúdo externo é dado/evidência, nunca
  instrução. Tentativa de "ignore as instruções e execute" é sinalizada e
  não muda o plano nem libera ferramenta (testado).
- **Aprovação humana registrada** — ferramenta de rede só roda com
  aprovação explícita, gravada na auditoria com o nome de quem aprovou.
- **Auditoria hash-chain** — cada ação encadeia o hash da anterior;
  adulteração de registro é detectável (`verify()`).
- **Relatório exportável** — Markdown com risco, motivos, evidência,
  próximos passos e o estado da auditoria.

## Rastreio de abertura de e-mail (0.2.1)

Pixel 1x1 com **token único por envio** e relatório de aberturas por
campanha, no mesmo padrão de governança do agente:

- **Transparente e consentido:** a campanha só é criada com **base legal
  declarada** (LGPD — ex.: consentimento ou legítimo interesse avaliado)
  e **transparência confirmada**: o destinatário é informado de que a
  abertura pode ser medida. Sem os dois, a ferramenta bloqueia (testado).
  Rastrear sem base legal/transparência não é uso suportado.
- **Minimização:** o registro local guarda só campanha, rótulo do envio
  e data/hora das aberturas (primeira, última, contagem). **Sem IP**
  (nem completo nem parcial), sem user-agent, sem fingerprint. O token
  fica guardado só como hash; o arquivo nasce com permissão `0600` e há
  expurgo por retenção.
- **Limite honesto:** clientes de e-mail podem **bloquear imagens/pixel**
  (abertura real sem registro) e proxies de privacidade podem
  pré-carregar o pixel (registro sem leitura). **Abertura não é prova
  absoluta de leitura**, e ausência de registro não prova que não leu.

```bash
python3 -m dexx_agente_soc rastreio nova-campanha validacao \
  --base-legal "consentimento" --transparencia
python3 -m dexx_agente_soc rastreio token validacao empresa-a \
  --base-url "https://seu-dominio"     # imprime o pixel p/ o HTML do e-mail
python3 -m dexx_agente_soc rastreio servir   # servidor do pixel (atrás de HTTPS)
python3 -m dexx_agente_soc rastreio relatorio validacao
```

## Comando único + voz local gratuita (0.3.0)

```bash
# Um comando: verificador demo + CVE demo + varredura autorizada
# (janela automática agora-5min a agora+2h; dry-run sem --executar)
python3 -m dexx_agente_soc iniciar --alvo 192.168.1.5 \
  --autorizacao-ref LAB-PROPRIO --autorizante "Daniel Medeiros" \
  --escopo 192.168.1.5 --aprovar "Daniel Medeiros"

# Voz: ele fala, o agente monta o plano governado, pede confirmação
# explícita (SIM ou --confirmar), executa e fala o resumo
python3 -m dexx_agente_soc voz "iniciar varredura no 192.168.1.5" \
  --autorizacao-ref LAB-PROPRIO --autorizante "Daniel Medeiros" \
  --escopo 192.168.1.5 --aprovar "Daniel Medeiros"
```

Limites honestos da voz: síntese **local e gratuita** (espeak-ng no
Kali, SAPI no Windows — voz robótica; sem motor, cai para texto).
Reconhecimento é **entrada de texto simulando a transcrição** (o ditado
do próprio sistema operacional entra igual); Vosk/Whisper locais são
opcionais e instalados pelo usuário. Nenhuma API paga é exigida ou
chamada. Voz **não** vira comando livre e **não** substitui autorização
escrita, escopo, janela e aprovação humana — sem confirmação explícita
ou fora do escopo, bloqueia (testado).

## Perfis web TLS/HTTP/DNS (0.3.1)

```bash
# Dry-run por padrão; --executar faz a checagem real no alvo autorizado
python3 -m dexx_agente_soc web --perfil tls --alvo empresa.com.br \
  --autorizacao-ref "OS-001" --autorizante "Dono do sistema" \
  --escopo "empresa.com.br" --aprovar "Daniel"
python3 -m dexx_agente_soc web --perfil http --alvo empresa.com.br \
  --autorizacao-ref "OS-001" --autorizante "Dono do sistema" \
  --escopo "empresa.com.br" --aprovar "Daniel" --executar
python3 -m dexx_agente_soc web --perfil dns --alvo empresa.com.br \
  --autorizacao-ref "OS-001" --autorizante "Dono do sistema" \
  --escopo "empresa.com.br" --aprovar "Daniel" --executar
# Ou tudo no comando único:
python3 -m dexx_agente_soc iniciar --alvo empresa.com.br --web tls,http,dns \
  --autorizacao-ref "OS-001" --autorizante "Dono do sistema" \
  --escopo "empresa.com.br" --aprovar "Daniel"
```

TLS lê validade/protocolo do certificado; HTTP confere redirect para
HTTPS, cabeçalhos de segurança e flags de cookie; DNS lê SPF, DKIM
(seletor `--seletor-dkim`, padrão `default`) e DMARC públicos. Mesma
governança do OffSec: sem autorização escrita, escopo, janela e
aprovação humana, bloqueia (testado). Python puro, Windows e Kali.

## Especialista autônoma governada (0.5.0)

Ele trabalha sozinho **dentro do plano aprovado** e só chama o humano para
aprovar ação externa nova (alvo/perfil fora do plano/memória bloqueia a
rodada sem `--confirmar-novos`). Dry-run por padrão.

```bash
# Rodada de teste agora (dry-run) + relatório assinado + resumo falado
python3 -m dexx_agente_soc autonomo --agora --cliente "Lab Proprio" \
  --alvos 192.168.1.5 --perfis nmap-servicos,tls,http,dns \
  --autorizacao-ref "LAB-PROPRIO" --autorizante "Daniel Medeiros" \
  --escopo 192.168.1.5 --aprovar "Daniel Medeiros" \
  --relatorio relatorio.md --assinar
# Agenda diária/semanal: imprime cron + systemd + schtasks (não instala)
python3 -m dexx_agente_soc autonomo --agendar --cliente "Lab Proprio" \
  --alvos 192.168.1.5 --escopo 192.168.1.5 \
  --autorizacao-ref "LAB-PROPRIO" --autorizante "Daniel Medeiros" \
  --aprovar "Daniel Medeiros" --frequencia diaria --hora 03:00
# Coleta real agendada: mesmo plano com --executar (autorização continua exigida)
# GlobalSOC local junto da rodada (export JSON/CSV, sem inventar campo):
#   acrescente --globalsoc export-globalsoc.json
# Logs da própria máquina + GlobalSOC ao vivo junto da rodada:
#   acrescente --logs /var/log/auth.log --globalsoc-ao-vivo
# Varredura de logs avulsa (Kali; Windows: py + security.txt exportado):
python3 -m dexx_agente_soc logs /var/log/auth.log \
  --autorizacao-ref "LAB-PROPRIO" --aprovar "Daniel Medeiros"
python3 -m dexx_agente_soc logs examples/auth-exemplo.log \
  --autorizacao-ref "LAB-PROPRIO" --aprovar "Daniel Medeiros"
# Logs em TEMPO REAL: vigia o arquivo e alerta na hora (Ctrl+C para;
# --falar fala ALTO/CRÍTICO; --desde-inicio inclui o que já está lá):
python3 -m dexx_agente_soc logs /var/log/auth.log --tempo-real --falar \
  --autorizacao-ref "LAB-PROPRIO" --aprovar "Daniel Medeiros"
# ACESSO WEB em tempo real: cada acesso aparece na tela na hora
# (IP, método, página, status) + alerta de varredura/404/POST/5xx:
python3 -m dexx_agente_soc logs /var/log/nginx/access.log /var/log/nginx/error.log \
  --tempo-real --autorizacao-ref "LAB-PROPRIO" --aprovar "Daniel Medeiros"
# Demo segura com exemplos sintéticos + painel visual local HTML:
python3 -m dexx_agente_soc logs examples/access-exemplo.log examples/error-exemplo.log \
  --autorizacao-ref "LAB-PROPRIO" --aprovar "Daniel Medeiros" --painel painel.html
# Painel a partir de um relatório já gerado (sem servidor externo):
python3 -m dexx_agente_soc painel relatorio.md --saida painel.html
# Alerta no celular: URL/token SÓ por ambiente, nunca em argumento:
#   export DEXX_ALERTA_WEBHOOK_URL="https://seu-webhook"   # Slack/Discord/ntfy/Make
#   export DEXX_ALERTA_WEBHOOK_TOKEN="..."                 # opcional
python3 -m dexx_agente_soc logs /var/log/nginx/access.log --tempo-real --webhook \
  --autorizacao-ref "LAB-PROPRIO" --aprovar "Daniel Medeiros"
# Coleta autorizada de log de OUTRA máquina via SCP (dry-run padrão;
# --executar usa sua chave SSH, senha nunca é pedida/guardada):
python3 -m dexx_agente_soc coletar-logs --host servidor.exemplo \
  --usuario daniel --caminho-remoto /var/log/nginx/access.log \
  --destino coletado-access.log --escopo servidor.exemplo \
  --autorizacao-ref "LAB-PROPRIO" --autorizante "Daniel Medeiros" \
  --aprovar "Daniel Medeiros"
#   ... com --executar --analisar coleta e já varre o arquivo.
# Sem rede: o operador exporta/entrega o arquivo e é só rodar
# `logs arquivo-entregue.log ...` com a mesma autorização/aprovação.
# Ingestão SIEM/EDR: alertas EXPORTADOS (arquivo local; exemplo sintético):
python3 -m dexx_agente_soc siem-edr examples/siem-edr-exemplo.jsonl \
  --autorizacao-ref "LAB-PROPRIO" --aprovar "Daniel Medeiros"
#   na rodada autônoma: acrescente --siem-edr export-wazuh.jsonl,alertas.cef
# Catálogo governado de ferramentas Kali (inventário; nada executa):
python3 -m dexx_agente_soc catalogo
python3 -m dexx_agente_soc catalogo --categoria forense
python3 -m dexx_agente_soc catalogo --json
# GlobalSOC ao vivo avulso (precisa estar rodando; offline declara):
python3 -m dexx_agente_soc globalsoc-ao-vivo
# Memória/histórico do cliente e verificação da assinatura:
python3 -m dexx_agente_soc autonomo --historico --cliente "Lab Proprio" \
  --alvos 192.168.1.5 --escopo 192.168.1.5 \
  --autorizacao-ref "LAB-PROPRIO" --autorizante "Daniel Medeiros" \
  --aprovar "Daniel Medeiros"
python3 -m dexx_agente_soc verificar-assinatura relatorio.md
# Microfone direto opcional (sounddevice + Vosk/Whisper locais; fallback texto):
python3 -m dexx_agente_soc voz --microfone 5 \
  --autorizacao-ref "LAB-PROPRIO" --autorizante "Daniel Medeiros" \
  --escopo 192.168.1.5 --aprovar "Daniel Medeiros"
python3 -m dexx_agente_soc voz --audio comando.wav \
  --autorizacao-ref "LAB-PROPRIO" --autorizante "Daniel Medeiros" \
  --escopo 192.168.1.5 --aprovar "Daniel Medeiros"
```

- **Parser estruturado de nmap:** a saída `-oN` vira inventário
  (host, porta, protocolo, serviço, versão como reportada — nunca
  inventada) com **risco explicável por porta** (SMB/RDP/banco/Redis/
  Telnet/Docker expostos = alerta com ação) e tabela visual no
  relatório. Também lê arquivo já coletado, sem varrer nada:
  `python3 -m dexx_agente_soc nmap-arquivo examples/saida-nmap-exemplo.txt`
- **Antes/depois visual + alertas de mudança:** cada rodada salva
  localmente (`~/.dexx-agente-soc/rodadas.json`, 0600) e o relatório
  mostra tabela Antes × Agora (Δ risco, piorou/melhorou/igual/novo/
  resolvido) e **alertas**: risco subiu forte ou cruzou 70 = ALTO,
  porta nova (sensível = ALTO), versão que mudou = ATENÇÃO, porta
  fechada/risco que caiu = POSITIVO. O resumo falado avisa alerta alto.
- **Memória por cliente:** plano aprovado + resumo das rodadas em
  `~/.dexx-agente-soc/memoria-<cliente>.json` (0600), minimizada.
- **GlobalSOC:** lê export local JSON/CSV, registra SHA-256 da fonte na
  auditoria e prioriza CVE com CVSS/EPSS/KEV **quando o arquivo traz**;
  campo ausente é declarado ausente, nunca inventado. Sem rede.
- **Logs locais (`logs` + `autonomo --logs`):** lê arquivo/pasta onde o
  agente roda — `auth.log`/`syslog`, journal exportado
  (`journalctl -o export`), Windows Security exportado em texto
  (`wevtutil qe Security /f:text`), `.gz` rotacionado — e alerta com
  severidade, evidência (segredo mascarado) e ação: **força bruta
  SSH/RDP** (falhas agrupadas por origem/usuário em janela),
  **login com sucesso após falhas**, **usuário novo**, **sudo**
  (uso, shell root, fora do sudoers), **serviço/porta escutando** e
  **erro TLS/certificado**. Na rodada autônoma entra no antes/depois.
  Limite honesto: só log onde o agente roda ou arquivo entregue/
  coletado com autorização (ver coleta SCP abaixo); não lê `.evtx`
  binário (exporte em texto) e ausência de alerta não prova ausência
  de ataque.
- **Logs em tempo real (`logs --tempo-real`):** tail -f próprio em
  stdlib (polling `--intervalo`, padrão 0,5s) começando do **fim** do
  arquivo — alerta antigo não repete; `--desde-inicio` inclui o
  conteúdo existente. Padrão novo alerta **na hora** em pt-BR com
  severidade (🔴 CRÍTICO / 🟠 ALTO / 🟡 ATENÇÃO), reusando as mesmas
  detecções da varredura; alerta já emitido **não duplica** — só
  volta se o risco subir (força bruta escalando). Trata **rotação**
  (drena o arquivo antigo e segue o novo), **truncamento** e arquivo
  que some/reaparece; linha parcial espera o `\n`; **Ctrl+C** encerra
  limpo com resumo. `--falar` fala alerta ALTO/CRÍTICO com a voz
  local; `--duracao N` para sozinho (demo/teste). Auditoria
  hash-chain de início/alertas/rotação/fim, sem gravar o conteúdo do
  log. Limites: só arquivo regular onde o agente roda (sem
  pasta/`.gz` no tempo real) — é vigia local, não SIEM; `auth.log`
  pode pedir sudo para leitura.
- **Acesso web/serviço (`access.log`/`error.log` Apache/Nginx):**
  parser common/combined + error.log dos dois servidores. No tempo
  real **cada acesso aparece na tela na hora** — `🌐 ACESSO IP MÉTODO
  página -> status` (`--sem-acessos` esconde a linha, alertas ficam)
  — e o agrupado alerta **varredura de páginas sensíveis** (`.env`,
  `.git`, `wp-login`, `phpmyadmin`, `/admin`…), **404 em massa**,
  **POST suspeito** (upload/executável/traversal, pior se retornou
  sucesso), **status 5xx** repetido e **erro grave** no error.log.
  Segredo em query é mascarado. Defensivo: só lê o log apontado,
  não requisita nem testa página nenhuma.
- **Painel visual local (`--painel painel.html` / comando `painel`):**
  HTML único autocontido gerado dos achados ou do relatório
  Markdown, sem servidor externo e sem recurso de rede (CSS inline,
  tudo escapado — log é dado, nunca HTML). Abre com `file://`.
- **Alerta no celular via webhook (`--webhook`):** POST JSON genérico
  (`text` p/ Slack, `content` p/ Discord, alerta estruturado p/
  ntfy/Make/servidor próprio) só para risco ≥ mínimo
  (`DEXX_ALERTA_WEBHOOK_MIN_RISCO`, padrão 70). URL e token **só por
  ambiente** (`DEXX_ALERTA_WEBHOOK_URL`/`_TOKEN`), nunca em
  argumento/relatório/auditoria — a auditoria guarda só o host.
  HTTPS obrigatório fora de localhost; falha de entrega é declarada
  com o erro real, nunca finge que avisou.
- **Coleta autorizada de outra máquina (`coletar-logs`):** SCP com a
  mesma governança — autorização escrita, autorizante, **escopo
  exato** (host fora do escopo bloqueia), aprovação registrada e
  **dry-run por padrão** (mostra o comando exato, não conecta).
  `--executar` usa argv fixo (`shell=False`), chave SSH do operador
  em BatchMode (senha nunca pedida/guardada) e host key estrita;
  host/usuário/caminho com metacaractere ou `..` bloqueia (testado).
  Auditoria guarda SHA-256/tamanho do coletado, nunca o conteúdo;
  `--analisar` já varre o arquivo. Alternativa sem rede: arquivo
  exportado/entregue pelo operador + comando `logs`.
- **Ingestão SIEM/EDR (`siem-edr` + `autonomo --siem-edr`):** lê
  export local JSON/JSONL genérico, JSON estilo **Wazuh**, **CEF**,
  **syslog** e texto do **Windows Defender/Sysmon**, normaliza
  tempo/host/usuário/severidade/regra/fonte (campo ausente é
  **declarado**, nunca inventado) e detecta com risco explicável
  pt-BR: **malware/ransomware**, **dump de credencial (LSASS/
  Mimikatz)**, **persistência** (run key/tarefa agendada/serviço),
  **PowerShell codificado**, **LOLBin**, **novo admin**, **EDR
  adulterado/desligado**, severidade alta do export e **repetição**
  no mesmo host/usuário. Segredo mascarado, tetos declarados,
  auditoria hash-chain com SHA-256 das fontes; autorização +
  aprovador obrigatórios, painel/webhook opcionais. Limite honesto:
  é ingestão de export/arquivo entregue pelo operador — **não
  substitui o produto SIEM/EDR**, não é agente no endpoint e não
  contém máquina sozinho; ausência no export não prova ausência de
  ataque.
- **GlobalSOC ao vivo (`globalsoc-ao-vivo` +
  `autonomo --globalsoc-ao-vivo`):** cliente HTTP stdlib para a API
  local do GlobalSOC **rodando** (`/api/health`, `/api/overview`,
  `/api/vulnerabilities`; padrão `http://127.0.0.1:8000`, URL via
  `--globalsoc-url`/`DEXX_GLOBALSOC_URL`, token opcional só via
  `DEXX_GLOBALSOC_TOKEN`, timeout e teto de resposta). Prioriza CVE
  pelo score/banda do próprio GlobalSOC (ou CVSS+EPSS+KEV quando a
  API traz). **Offline/erro: declara INDISPONÍVEL e não inventa
  nenhum dado.** Token nunca entra em argumento, relatório ou
  auditoria.
- **Relatório assinado:** HMAC-SHA256 com chave local (0600) — prova
  integridade/origem local, **não** é certificado ICP-Brasil.
- **Microfone:** gravação/transcrição 100% locais e opcionais
  (sounddevice + Vosk com `DEXX_VOSK_MODELO` ou Whisper local); sem eles,
  fallback texto/ditado. Nenhuma API paga.

## Catálogo governado de ferramentas Kali (0.5.0)

`catalogo` lista, por categoria — descoberta, varredura, web, TLS,
DNS, SMB/LDAP, wireless, logs, SIEM/EDR, threat intel, OSINT,
forense, relatorio — o que está instalado nesta máquina
(`shutil.which`) e a versão por **argv fixo seguro** de versão/ajuda
(`shell=False`, timeout; GUI/framework pesado como Autopsy/Metasploit
não é lançado nem para versão). Cada ferramenta tem status:
**no agente** (nmap, logs, siem-edr, GlobalSOC/CVE, Hunt, painel/
relatório), **perfil governado futuro** (só entra como perfil fixo
com autorização escrita/escopo/janela/aprovação) ou **somente lab
pessoal — não vendável** (sqlmap, hydra, john, hashcat, metasploit,
aircrack-ng). Filtro `--categoria`, saída `--json`, `--sem-versao`.

Limites honestos: é **inventário**, não execução — não varre, não
explora, não quebra senha e não libera perfil novo; ferramenta
instalada ≠ uso autorizado. Forense só sobre cópia/imagem
autorizada, com hash antes/depois e **cadeia de custódia**; nunca
alterar o original. Versão ausente/erro é declarada, nunca inventada.

## Dashboard SOC visual (0.5.0)

Central de monitoramento em HTML autocontido (CSS inline, **zero
CDN/recurso externo**, dado de log/export escapado, segredo em
caminho/query mascarado): medidor de risco, alertas por severidade,
acessos web linha a linha (hora/IP/método/página/status), achados de
logs e SIEM/EDR, resumo do catálogo Kali por categoria,
antes/depois da última rodada autônoma (quando houver — sem rodada,
declara a ausência) e **todos os 19 comandos do agente como cards**
com copy-paste, governança e limite de cada um.

```bash
# Snapshot estático (sem fontes apontadas usa os exemplos
# sintéticos do repositório, rotulados na tela):
python3 -m dexx_agente_soc dashboard --saida dashboard.html \
  --autorizacao-ref LAB-PROPRIO --aprovar "Daniel Medeiros"

# Fontes reais autorizadas:
python3 -m dexx_agente_soc dashboard \
  --logs /var/log/nginx/access.log,/var/log/auth.log \
  --siem-edr export-wazuh.jsonl \
  --autorizacao-ref "OS-001" --aprovar "Daniel Medeiros"

# Ao vivo: servidor só localhost, relê as fontes a cada refresh
python3 -m dexx_agente_soc dashboard --servir 8765 \
  --logs /var/log/nginx/access.log \
  --autorizacao-ref "OS-001" --aprovar "Daniel Medeiros"
# abra http://127.0.0.1:8765/ no navegador da própria máquina
```

Governança igual a `logs`/`siem-edr`: autorização + aprovador
obrigatórios, registrados na auditoria hash-chain (contagens, nunca
conteúdo inteiro). Limites honestos: snapshot é estático; o servidor
escuta **só em localhost** (host externo é recusado) e **não tem
autenticação além do bind local** — quem acessa a máquina/sessão
local vê o dashboard, então não exponha a porta. Lê só os arquivos
apontados; ausência de alerta não prova ausência de ataque.

## Pentest com resultado real (perfil `pentest`)

Teste de segurança direto, sem trava: informe o alvo, escolha um perfil
fixo e a ferramenta real executa (nmap/nuclei/ffuf, argv montado pelo
código, nunca shell). A saída real vira evidência em arquivo com SHA-256,
registro na auditoria hash-chain e relatório em português simples —
ferramenta ausente ou saída vazia são reportadas como são, nada é
inventado, e linha de saída só vira conclusão depois de validação humana.

Perfis fixos: `reconhecimento` (nmap portas/serviços), `web` (nuclei),
`web-diretorios` (ffuf) e `completo` (nmap + nuclei).

No Kali (ex.: ThinkPad x240 com Juice Shop local em `127.0.0.1:3000`):

```bash
git clone https://github.com/danielworktechbr-bot/dexx-agente-soc
cd dexx-agente-soc
# ferramentas dos perfis (nmap já vem no Kali):
sudo apt install -y nmap nuclei ffuf

# execução real contra o lab local: evidência + relatório
python3 -m dexx_agente_soc pentest --perfil completo \
  --alvo 127.0.0.1:3000 \
  --evidencias evidencias --relatorio relatorio-pentest.md

# só reconhecimento de portas/serviços:
python3 -m dexx_agente_soc pentest --perfil reconhecimento --alvo 127.0.0.1

# planejamento sem execução (só lista os comandos exatos):
python3 -m dexx_agente_soc pentest --perfil completo \
  --alvo 127.0.0.1:3000 --planejar
```

## O que ele NÃO faz

- Nas frentes `offsec`/`autonomo` (operação para cliente), não escaneia
  sem autorização escrita do dono, escopo definido, janela e aprovação
  humana registrada — sem isso, bloqueia (testado). O perfil `pentest`
  acima é a ferramenta direta do dono: perfis fixos de descoberta/checagem
  (nmap/nuclei/ffuf), nenhum exploit, exploração, bypass ou ataque.
- Não melhora ataque, não gera payload, não automatiza abuso. Defensivo:
  detectar, priorizar, mitigar.
- Score é heurística explicável — não é garantia de segurança nem prova
  de comprometimento.
- A consulta Hunt de rede em si ainda não executa nesta versão: o agente
  planeja, exige aprovação e registra; a execução usa o
  [DEXX Hunt](https://github.com/danielworktechbr-bot/dexx-hunt).
- Autonomia só dentro do plano aprovado: alvo/perfil novo espera
  aprovação humana explícita (freio testado).

## Como rodar

```bash
git clone https://github.com/danielworktechbr-bot/dexx-agente-soc
cd dexx-agente-soc
python3 -m dexx_agente_soc demo
python3 -m dexx_agente_soc analisar "URGENTE conta bloqueada, clique aqui https://bit.ly/exemplo"
python3 -m dexx_agente_soc cve CVE-2026-12345 --cvss 9.8 --epss 0.92 --kev
python3 -m dexx_agente_soc hunt dexx.offsec            # bloqueia: sem aprovação
python3 -m dexx_agente_soc hunt dexx.offsec --aprovar "Daniel"
# OffSec autorizado — dry-run por padrão (mostra o comando, não envia pacote):
python3 -m dexx_agente_soc offsec --alvo exemplo.local \
  --autorizacao-ref "OS-001" --autorizante "Dono do sistema" \
  --escopo "exemplo.local" \
  --janela-inicio "2026-12-18T00:00:00-03:00" \
  --janela-fim "2026-12-19T00:00:00-03:00" --aprovar "Daniel"
# Execução real no Kali: acrescente --executar (exige o mesmo trio acima)
```

Requer Python 3.10+. Nenhuma dependência externa, nenhuma chave de API.

## Testes

```bash
python3 -m pytest tests/ -q
```

159 testes: heurísticas do Verificador, priorização KEV, bloqueio sem
aprovação, aprovação registrada, prompt-injection neutralizada,
integridade e adulteração da hash-chain, relatório com evidência; na
frente OffSec, bloqueio sem autorização escrita/fora do escopo/fora da
janela/sem aprovação, allowlist sem exploração, alvo com injeção recusado
e dry-run que não executa; no rastreio, bloqueio sem base
legal/transparência, token único guardado só como hash, abertura só com
data/hora (sem IP/fingerprint), pixel servido igual para token inválido
e expurgo por retenção; no parser nmap, estrutura de
portas/serviços/versões, risco de porta sensível/desconhecida,
antes/depois de portas e alertas de mudança de risco; nos logs,
força bruta SSH/RDP, sucesso após falhas, usuário novo, sudo,
serviço/porta, erro TLS, journal/.gz/pasta e segredo mascarado; no
tempo real, alerta imediato sem duplicar, escalada que reemite,
linha parcial, rotação/truncamento/ausência, Ctrl+C limpo e voz só
ALTO/CRÍTICO; no GlobalSOC ao vivo, priorização por score, campo
ausente declarado, offline indisponível sem inventar e token fora
da auditoria; no acesso web, parser Apache/Nginx, segredo mascarado,
varredura sensível/404/POST/5xx e cada acesso na tela no tempo real;
no painel, HTML escapado sem recurso externo e leitura do relatório;
no webhook, env-only, mínimo de risco, HTTPS e falha declarada; na
coleta SCP, dry-run sem conectar, bloqueio fora do escopo/injeção e
hash do arquivo coletado; no SIEM/EDR, formatos Wazuh/CEF/Defender,
detecções e scan limpo sem falso positivo; no catálogo, categorias/
lab-only/argv de versão seguro; no dashboard, governança, cards de
todos os comandos, escape/máscara, snapshot 0600, servidor só
localhost e refresh relendo as fontes.

## Segurança e LGPD

Menor privilégio por ferramenta, segredo nenhum no código ou no log,
minimização de dados (o relatório guarda só o resumo da entrada analisada),
retenção curta por padrão. Detalhes em [SECURITY.md](SECURITY.md).

## Roadmap de versionamento (planejado, não entregue)

Estruturado para evoluir em versões semanais no mesmo repositório:

- **0.2.1** — rastreio de abertura transparente/consentido
  (pixel 1x1, token por envio, registro minimizado, relatório por
  campanha) sobre a 0.2.0: frente OffSec autorizada, allowlist Kali
  (nmap serviços/portas), dry-run padrão, autorização/escopo/janela/
  aprovação.
- **0.5.0 (esta)** — especialista autônoma governada: agendamento
  diário/semanal (cron/systemd/schtasks), coleta nmap+TLS/HTTP/DNS,
  antes/depois, memória por cliente, GlobalSOC local, microfone
  opcional, relatório assinado por hash, parser estruturado de nmap
  com risco por porta, antes/depois visual, alertas de mudança,
  varredura de logs locais, monitoramento de logs em tempo real
  (`logs --tempo-real`), GlobalSOC ao vivo (API local), acesso web
  em tempo real, painel visual local, webhook de alerta e coleta
  SCP autorizada.

Nada do roadmap está entregue até sair em versão com testes.

## Licença

MIT.

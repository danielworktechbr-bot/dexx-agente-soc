# Changelog — DEXX Agente SOC

## 0.5.0 — 2026-12-19
- Dashboard SOC visual (`dashboard.py` + comando `dashboard`):
  central local em HTML autocontido (zero CDN, dado escapado,
  segredo mascarado) com medidor de risco, alertas por severidade,
  acessos web linha a linha, achados de logs e SIEM/EDR, resumo do
  catálogo Kali, antes/depois da última rodada autônoma (ausência
  declarada) e **todos os 19 comandos do agente em cards
  copy-paste** com governança e limite. Snapshot `--saida
  dashboard.html` (0600; sem fontes usa exemplos sintéticos
  rotulados) ou `--servir PORTA` ao vivo relendo as fontes a cada
  refresh. Governança igual a `logs`/`siem-edr` (autorização +
  aprovador, auditoria hash-chain). Limites: servidor só localhost
  (host externo recusado), sem autenticação além do bind local —
  não expor a porta; snapshot estático.
- Catálogo governado de ferramentas Kali (`catalogo.py` + comando
  `catalogo [--categoria X] [--json] [--sem-versao]`): categorias
  descoberta, varredura, web, TLS, DNS, SMB/LDAP, wireless, logs,
  SIEM/EDR, threat intel, OSINT, forense e relatorio; detecção por
  `shutil.which` e versão por argv fixo seguro (`shell=False`,
  timeout; Autopsy/Metasploit não são lançados). Status por
  ferramenta: no agente / perfil governado futuro / somente lab
  pessoal não vendável (sqlmap, hydra, john, hashcat, metasploit,
  aircrack-ng). Forense com nota de cadeia de custódia (cópia
  autorizada, hash antes/depois, original intacto). Limites:
  inventário local apenas — não executa varredura/exploit/quebra de
  senha, não libera perfil, versão ausente declarada.
- Ingestão SIEM/EDR (`siem_edr.py` + comando `siem-edr` +
  `autonomo --siem-edr`): export local JSON/JSONL genérico, JSON
  estilo Wazuh, CEF, syslog e texto Windows Defender/Sysmon (.gz e
  pasta inclusos), normalização tempo/host/usuário/severidade/regra/
  fonte com campo ausente declarado, detecção explicável pt-BR —
  malware/ransomware (scan limpo não alerta), dump de credencial
  LSASS/Mimikatz, persistência (run key/tarefa/serviço), PowerShell
  codificado/oculto, LOLBin, novo admin, EDR adulterado/desligado,
  severidade alta do export e repetição no mesmo host/usuário.
  Governança igual a `logs` (autorização + aprovador obrigatórios),
  segredo mascarado, tetos declarados, auditoria hash-chain com
  SHA-256 das fontes, painel/webhook opcionais, exemplo sintético
  rotulado em `examples/siem-edr-exemplo.jsonl`. Limites: ingestão
  de export/arquivo do operador — não substitui o produto SIEM/EDR,
  sem agente no endpoint, sem contenção automática.
- Especialista autônoma governada (`autonomo`): agendamento diário/semanal
  gerando linha cron, units systemd e comando schtasks do Windows (não
  instala nada sozinho), modo `--agora` para teste, coleta governada
  nmap+TLS/HTTP/DNS nos escopos aprovados, comparação antes/depois entre
  rodadas salvas localmente, resumo falado pela voz existente e relatório
  com auditoria hash-chain. Dry-run por padrão.
- Freio humano: alvo/perfil novo em relação ao plano/memória do cliente
  bloqueia a rodada sem `--confirmar-novos` (testado).
- Memória por cliente local e minimizada (plano aprovado + resumo das
  rodadas, JSON atômico 0600).
- Integração GlobalSOC por arquivo local JSON/CSV: registra SHA-256 da
  fonte, prioriza CVE com CVSS/EPSS/KEV quando presentes e declara campo
  ausente sem inventar valor. Nenhuma rede acessada.
- Microfone direto opcional (`voz --microfone/--audio`): sounddevice +
  Vosk (modelo local via DEXX_VOSK_MODELO) ou Whisper local, fallback
  texto; nenhuma API paga.
- Relatório assinado por hash (`--assinar` + `verificar-assinatura`):
  HMAC-SHA256 com chave local 0600; integridade/origem local, não é
  certificado ICP-Brasil.
- Parser estruturado de nmap (`nmap_parser.py` + comando local
  `nmap-arquivo`): host/porta/protocolo/serviço/versão como reportada,
  risco explicável por porta (SMB/RDP/banco/Redis/Telnet/Docker etc.
  geram alerta com ação), tabela visual de portas no relatório e
  inventário estruturado na evidência/auditoria. `open|filtered` não
  vira porta aberta; versão ausente é declarada, nunca inventada.
- Antes/depois visual no relatório da rodada: tabela Antes × Agora
  com Δ risco e estado (piorou/melhorou/igual/novo/resolvido) +
  seção de alertas de mudança (risco subiu forte/cruzou 70 = ALTO,
  porta nova sensível = ALTO, versão mudou = ATENÇÃO, porta
  fechada/risco caiu = POSITIVO); resumo falado avisa alerta alto.
- Varredura de logs locais (`logs.py` + comando `logs` +
  `autonomo --logs`): arquivo/pasta onde o agente roda (auth.log/
  syslog, journal exportado, Windows Security em texto via wevtutil,
  .gz), detecção explicável pt-BR com severidade/evidência/ação —
  força bruta SSH/RDP agrupada por origem/usuário em janela, login
  com sucesso após falhas, usuário novo (UID=0 = crítico), sudo
  (uso/shell root/fora do sudoers), serviço/porta escutando (risco
  do parser nmap) e erro TLS/certificado. Segredo mascarado na
  evidência, teto de arquivos/linhas declarado, auditoria hash-chain
  com SHA-256 das fontes (nunca o conteúdo inteiro). Na rodada
  autônoma entra no antes/depois e o resumo falado avisa risco alto.
  Limites: só log local/arquivo entregue, sem coleta remota, sem
  .evtx binário, ausência de alerta não prova ausência de ataque.
- GlobalSOC ao vivo (`globalsoc-ao-vivo` +
  `autonomo --globalsoc-ao-vivo/--globalsoc-url`): cliente HTTP
  stdlib p/ API local do GlobalSOC rodando (/api/health, /api/
  overview, /api/vulnerabilities; padrão http://127.0.0.1:8000, URL
  configurável, token opcional só via DEXX_GLOBALSOC_TOKEN, timeout,
  teto de resposta, credencial embutida na URL recusada). Prioriza
  CVE pelo score/banda do GlobalSOC ou CVSS+EPSS+KEV; campo ausente
  declarado. Offline/erro/timeout: finding INDISPONÍVEL com o erro
  real, nenhum dado inventado. Token nunca em argumento/auditoria.
- Monitoramento de logs em tempo real (`logs --tempo-real`): tail -f
  próprio stdlib com polling (`--intervalo`, padrão 0,5s), começando
  do fim do arquivo (`--desde-inicio` inclui o existente), alerta
  imediato pt-BR com severidade reusando as detecções de `logs.py`,
  sem duplicar alerta já emitido (só reemite se o risco subir —
  escalada), rotação (drena o antigo, segue o novo), truncamento,
  arquivo ausente/reaparecido, linha parcial em buffer, Ctrl+C
  limpo com resumo, `--duracao` p/ demo/teste e `--falar` p/ resumo
  falado opcional de alerta ALTO/CRÍTICO (voz local). Auditoria
  hash-chain de início/alertas/rotação/fim sem gravar o conteúdo do
  log. Só arquivo regular local (sem pasta/.gz, sem coleta remota).
- Acesso web/serviço em tempo real (`acesso_web.py`, integrado ao
  `logs`): parser access.log common/combined e error.log de
  Apache/Nginx; no `--tempo-real` cada acesso aparece na tela na
  hora (IP, método, página, status; `--sem-acessos` esconde a
  linha) e o agrupado alerta varredura de páginas sensíveis
  (.env/.git/wp-login/phpmyadmin/admin…), 404 em massa, POST
  suspeito (upload/executável/traversal), status 5xx e erro grave
  no error.log. Segredo em query mascarado; só lê log apontado.
  Exemplos sintéticos `examples/access-exemplo.log` e
  `examples/error-exemplo.log`.
- Painel visual local (`painel.py`, `--painel` em logs/autonomo/
  coletar-logs + comando `painel relatorio.md`): HTML único
  autocontido dos achados/relatório, sem servidor nem recurso
  externo, conteúdo escapado, arquivo 0600.
- Alerta no celular via webhook (`webhook.py`, `--webhook` em
  logs/autonomo): POST JSON genérico (text/content + estruturado),
  URL/token só por env (DEXX_ALERTA_WEBHOOK_URL/_TOKEN/_MIN_RISCO),
  HTTPS fora de localhost, auditoria só com host, falha declarada.
- Coleta autorizada de log de outra máquina (`coleta.py`, comando
  `coletar-logs`): SCP governado (autorização/autorizante/escopo
  exato/aprovação, dry-run padrão, argv fixo shell=False, chave SSH
  BatchMode, host key estrita, bloqueio de injeção/`..`/fora do
  escopo), auditoria com SHA-256 do coletado; `--analisar` varre o
  arquivo. Alternativa arquivo entregue documentada.
- 117 testes (102 anteriores + 15 de acesso web/painel/webhook/
  coleta). Etapas tempo real e acesso/painel/webhook/coleta ainda
  não publicadas.

## 0.3.1 — 2026-12-18
- Perfis web defensivos governados (`web`): TLS (validade/protocolo do
  certificado), HTTP (redirect HTTPS, cabeçalhos de segurança, flags de
  cookie) e DNS/e-mail (SPF/DKIM/DMARC). Mesmas regras do OffSec:
  autorização escrita, escopo exato, janela, aprovação humana, dry-run
  por padrão, auditoria hash-chain, bloqueio fora do escopo (testado).
  Python puro stdlib, Windows e Kali, sem dependência paga.
- `iniciar --web tls,http,dns`: etapa web opcional no comando único.
- 58 testes (14 novos de perfis web e bloqueios).

## 0.3.0 — 2026-12-18
- Comando único `iniciar`: verificador demo + CVE demo + varredura
  autorizada num comando só, janela automática (agora-5min a agora+2h).
  Dry-run por padrão; sem autorização escrita/escopo/aprovação, bloqueia.
- Voz local gratuita (`voz`): frase tipo "iniciar varredura no
  192.168.1.5" vira plano governado, exige confirmação explícita antes
  de executar e fala o resumo. Síntese espeak-ng (Kali) / SAPI
  PowerShell (Windows), fallback texto sem motor. Reconhecimento por
  entrada de texto simulando transcrição (ditado do SO entra igual);
  interface pronta para Vosk/Whisper locais opcionais. Nenhuma API paga.
  Voz nunca vira comando livre nem substitui autorização.
- 44 testes (14 novos: parser de frase, bloqueio sem
  confirmação/autorização/escopo, fallback e motores de voz, iniciar).

## 0.2.1 — 2026-12-18
- Ferramenta de rastreio de abertura de e-mail transparente e consentida:
  pixel 1x1 com token único por envio (só o hash fica no registro),
  registro local apenas de data/hora e contagem — sem IP, sem
  user-agent, sem fingerprint (minimização LGPD). Campanha só nasce com
  base legal declarada e transparência confirmada; sem isso, bloqueio
  testado. Relatório de aberturas por campanha com aviso de que pixel
  não é prova absoluta de leitura. Expurgo por retenção. Nenhum e-mail
  enviado nesta versão.

## 0.2.0 — 2026-12-18
- Frente OffSec autorizada no mesmo repositório: varredura sincronizada
  com Kali Linux via allowlist de perfis fixos (nmap-servicos, nmap-portas).
- Bloqueio testado sem autorização escrita, fora do escopo, fora da janela
  ou sem aprovação humana registrada. Dry-run por padrão; execução real só
  com flag explícita. Auditoria hash-chain compartilhada com a frente SOC.
- Nenhum exploit/exploração/bypass/ataque. Nenhuma varredura real executada
  na construção desta versão.

## 0.1.0 — 2026-12-18
- Agente SOC defensivo enxuto: orquestrador, Verificador, Threat Intel
  (KEV/EPSS/CVSS), Hunt atrás de aprovação, anti prompt-injection,
  auditoria hash-chain, relatório com evidência. 9 testes.

## Planejado (não entregue)
- GlobalSOC ao vivo por API autorizada (hoje: arquivo local), PDF,
  voz natural pt-BR e multi-cliente operado (memória local entrou na 0.5.0).

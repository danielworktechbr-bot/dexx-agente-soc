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

## O que ele NÃO faz

- Não escaneia sistema sem autorização escrita do dono, escopo definido,
  janela e aprovação humana registrada — sem isso, bloqueia (testado).
  Mesmo autorizado: só descoberta de portas/serviços via allowlist Kali,
  nenhum exploit, exploração, bypass ou ataque.
- Não melhora ataque, não gera payload, não automatiza abuso. Defensivo:
  detectar, priorizar, mitigar.
- Score é heurística explicável — não é garantia de segurança nem prova
  de comprometimento.
- A consulta Hunt de rede em si ainda não executa nesta versão: o agente
  planeja, exige aprovação e registra; a execução usa o
  [DEXX Hunt](https://github.com/danielworktechbr-bot/dexx-hunt).
- Sem voz, sem agendamento e sem multi-cliente nesta versão (roadmap).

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

30 testes: heurísticas do Verificador, priorização KEV, bloqueio sem
aprovação, aprovação registrada, prompt-injection neutralizada,
integridade e adulteração da hash-chain, relatório com evidência; na
frente OffSec, bloqueio sem autorização escrita/fora do escopo/fora da
janela/sem aprovação, allowlist sem exploração, alvo com injeção recusado
e dry-run que não executa; no rastreio, bloqueio sem base
legal/transparência, token único guardado só como hash, abertura só com
data/hora (sem IP/fingerprint), pixel servido igual para token inválido
e expurgo por retenção.

## Segurança e LGPD

Menor privilégio por ferramenta, segredo nenhum no código ou no log,
minimização de dados (o relatório guarda só o resumo da entrada analisada),
retenção curta por padrão. Detalhes em [SECURITY.md](SECURITY.md).

## Roadmap de versionamento (planejado, não entregue)

Estruturado para evoluir em versões semanais no mesmo repositório:

- **0.2.1 (esta)** — rastreio de abertura transparente/consentido
  (pixel 1x1, token por envio, registro minimizado, relatório por
  campanha) sobre a 0.2.0: frente OffSec autorizada, allowlist Kali
  (nmap serviços/portas), dry-run padrão, autorização/escopo/janela/
  aprovação.
- **0.3.x (planejado)** — novos perfis defensivos na allowlist (ex.:
  inventário TLS), parser de saída estruturado, relatório comparativo
  antes/depois da correção.
- **0.4.x (planejado)** — conectores GlobalSOC ao vivo, varreduras
  agendadas com deduplicação dentro de janela autorizada.
- **0.5.x (planejado)** — memória longa por cliente, exportação PDF
  assinada, voz pt-BR.

Nada do roadmap está entregue até sair em versão com testes.

## Licença

MIT.

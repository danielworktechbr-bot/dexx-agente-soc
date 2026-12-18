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

19 testes: heurísticas do Verificador, priorização KEV, bloqueio sem
aprovação, aprovação registrada, prompt-injection neutralizada,
integridade e adulteração da hash-chain, relatório com evidência — e, na
frente OffSec, bloqueio sem autorização escrita/fora do escopo/fora da
janela/sem aprovação, allowlist sem exploração, alvo com injeção recusado
e dry-run que não executa.

## Segurança e LGPD

Menor privilégio por ferramenta, segredo nenhum no código ou no log,
minimização de dados (o relatório guarda só o resumo da entrada analisada),
retenção curta por padrão. Detalhes em [SECURITY.md](SECURITY.md).

## Roadmap de versionamento (planejado, não entregue)

Estruturado para evoluir em versões semanais no mesmo repositório:

- **0.2.0 (esta)** — frente OffSec autorizada: allowlist Kali (nmap
  serviços/portas), dry-run padrão, autorização/escopo/janela/aprovação.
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

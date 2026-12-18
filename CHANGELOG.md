# Changelog — DEXX Agente SOC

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
- 0.3.x perfis defensivos adicionais + relatório comparativo.
- 0.4.x conectores GlobalSOC ao vivo + agendamento em janela autorizada.
- 0.5.x memória por cliente, PDF assinado, voz pt-BR.

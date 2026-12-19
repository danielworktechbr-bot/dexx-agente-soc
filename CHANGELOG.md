# Changelog — DEXX Agente SOC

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
- 0.3.x perfis defensivos adicionais + relatório comparativo.
- 0.4.x conectores GlobalSOC ao vivo + agendamento em janela autorizada.
- 0.5.x memória por cliente, PDF assinado, voz natural pt-BR (a voz local gratuita entrou na 0.3.0).

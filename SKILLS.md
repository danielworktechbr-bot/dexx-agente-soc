# DEXX Agente SOC — Skills / Capacidades

Governança em todas: autorização escrita, escopo exato, janela, aprovação humana, auditoria hash-chain, dry-run padrão. Exemplo sintético rotulado; indisponível declarado; nenhum dado inventado.

| Categoria | Skill | Comando | Limite |
|---|---|---|---|
| SOC | Logs tempo real | `logs <arquivo> --tempo-real --falar` | Só log onde roda/coletado autorizado |
| SOC | Acesso web linha a linha | `logs access.log --tempo-real` | Apache/Nginx; não testa página |
| SOC | SIEM/EDR ingestão | `siem-edr <export>` | Export Wazuh/CEF/Defender; não substitui produto, não isola máquina |
| SOC | GlobalSOC ao vivo | `globalsoc-ao-vivo` | API local; offline declara indisponível |
| SOC | Dashboard central visual | `dashboard --saida dashboard.html` ou `dashboard --servir 8765` | Snapshot estático ou só localhost sem auth além do bind; todos os 19 comandos em cards copy-paste |
| Varredura | Nmap governado | `offsec --perfil nmap-servicos --executar` | Escopo fechado; sem exploit |
| Web | TLS/HTTP/DNS | `web --perfil tls\|http\|dns` | Timeout vira INDISPONÍVEL risco 40 |
| Autonomia | Rodada antes/depois | `autonomo --agora --executar` | Freio humano alvo novo `--confirmar-novos` |
| Catálogo | 42 ferramentas Kali, 13 categorias, forense | `catalogo [--categoria forense]` | Só inventário PATH+versão; lab-only fora do vendável |
| Forense | Custódia | via catálogo | Só cópia autorizada, hash antes/depois, original intacto |
| Relatório | Painel + assinatura | `painel`, `verificar-assinatura` | HTML local estático; HMAC não é ICP-Brasil |
| Alerta | Webhook celular | `--webhook` (env only) | URL/token nunca em argumento/auditoria |
| Coleta | SCP governado | `coletar-logs` | Chave SSH operador, host key estrito |
| Voz | Voz local | `voz` | Robótica, confirmação obrigatória |
| OSINT | Hunt aprovação | `hunt --aprovar` | Username público; rede no Hunt |
| Análise | Golpe/CVE | `analisar`, `cve` | Heurística explicável, não garantia |
| Rastreio | Abertura e-mail transparente | `rastreio` | LGPD, pixel ≠ prova de leitura |

Lab pessoal (não vendável): sqlmap, hydra, john, hashcat, metasploit, aircrack-ng.

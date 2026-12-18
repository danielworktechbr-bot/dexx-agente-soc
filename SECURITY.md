# Segurança — DEXX Agente SOC

- **Defensivo apenas.** Detectar, priorizar, mitigar. Nenhuma função de
  ataque ou payload. A frente OffSec só faz descoberta de portas/serviços
  via allowlist Kali (argv fixo, sem shell, sem comando livre), somente
  com autorização escrita, escopo exato, janela válida e aprovação humana
  registrada antes de cada execução; dry-run é o padrão e execução real
  exige flag explícita. Sem qualquer um desses itens: bloqueio.
- **Menor privilégio.** Cada ferramenta declara permissão (`read` ou
  `external`). Ação externa exige aprovação humana explícita, registrada
  na auditoria com o nome de quem aprovou.
- **Anti prompt-injection.** Conteúdo externo (mensagem, página, log) é
  tratado como dado/evidência. Padrões de instrução embutidos são
  sinalizados e nunca executados nem liberam ferramenta.
- **Auditoria hash-chain.** Toda ação é registrada encadeando o hash do
  registro anterior; adulteração é detectável.
- **Segredos.** Nenhuma credencial no código, no chat ou no log. Esta
  versão não usa chave de API.
- **LGPD.** Minimização: só o necessário para a análise; resumo truncado
  da entrada no relatório; nenhum dado pessoal de terceiro é coletado.
  Username consultado deve ser do próprio usuário ou de cliente autorizado.
- **Limites honestos.** Score é heurística explicável, não garantia.
  Ausência de sinal conhecido não prova que algo é seguro.

Reporte de vulnerabilidade: abra uma issue sem dados sensíveis ou fale com
[@dexx.offsec](https://www.instagram.com/dexx.offsec/).

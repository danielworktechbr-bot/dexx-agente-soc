from __future__ import annotations
import argparse, sys
from datetime import datetime
from .orchestrator import Orchestrator, ApprovalRequired
from .offsec import (Authorization, OffSecBlocked, ALLOWLIST,
                     autorizacao_janela_automatica)
from .webchecks import PERFIS_WEB
from .voz import (VozBlocked, executar_frase, falar, gravar_microfone,
                  ouvir, parse_frase, transcrever_audio)
from .tracking import RegistroRastreio, TrackingBlocked, servir
from .autonomo import (AutonomoBlocked, PlanoAutonomo, RegistroRodadas,
                       executar_rodada, gerar_cron, gerar_schtasks,
                       gerar_systemd, relatorio_rodada, resumo_rodada)
from .memoria import MemoriaCliente
from .nmap_parser import (parse_nmap, avaliar_portas,
                          tabela_portas_markdown)
from .tools import Finding
from .globalsoc import (GlobalSocBlocked, findings_globalsoc,
                       findings_globalsoc_ao_vivo)
from .logs import LogsBlocked, findings_logs, monitorar_logs_tempo_real
from .siem_edr import SiemEdrBlocked, findings_siem_edr
from .catalogo import (CATEGORIAS, CatalogoBlocked, catalogo_texto,
                       coletar_catalogo)
import json as _json
from .painel import painel_de_relatorio, salvar_painel
from .dashboard import (DashboardBlocked, coletar_dados_dashboard,
                        salvar_dashboard, servir_dashboard)
from .webhook import WebhookBlocked, enviar_alerta_webhook
from .coleta import ColetaBlocked, PlanoColeta, executar_coleta
from .assinatura import (assinar_relatorio, carregar_ou_criar_chave,
                         verificar_relatorio)
from .pentest import (PERFIS_PENTEST, PentestErro,
                      executar as executar_pentest, planejar as planejar_pentest,
                      relatorio_markdown as relatorio_pentest)
from pathlib import Path
REGISTRO_PADRAO = Path.home() / '.dexx-agente-soc' / 'rastreio.json'
DIR_PADRAO = Path.home() / '.dexx-agente-soc'

def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="dexx-agente-soc",
        description="Agente defensivo de cibersegurança (versão enxuta).")
    sub = p.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("demo", help="demonstração com dados sintéticos")
    a = sub.add_parser("analisar", help="analisar link/mensagem suspeita")
    a.add_argument("texto")
    c = sub.add_parser("cve", help="priorizar CVE")
    c.add_argument("cve"); c.add_argument("--cvss", type=float, default=0)
    c.add_argument("--epss", type=float, default=0); c.add_argument("--kev", action="store_true")
    h = sub.add_parser("hunt", help="pegada pública de username (exige --aprovar)")
    h.add_argument("username"); h.add_argument("--aprovar", metavar="NOME",
        help="aprovação humana explícita registrada para a ação externa")
    o = sub.add_parser("offsec", help="varredura Kali autorizada (dry-run por padrão)")
    o.add_argument("--perfil", default="nmap-servicos", choices=sorted(ALLOWLIST))
    o.add_argument("--alvo", required=True, help="alvo exato dentro do escopo autorizado")
    o.add_argument("--autorizacao-ref", required=True,
        help="referência da autorização ESCRITA (contrato/OS/e-mail do dono)")
    o.add_argument("--autorizante", required=True, help="quem autorizou (dono do sistema)")
    o.add_argument("--escopo", required=True,
        help="alvos autorizados separados por vírgula")
    o.add_argument("--janela-inicio", required=True, help="ISO 8601 com timezone")
    o.add_argument("--janela-fim", required=True, help="ISO 8601 com timezone")
    o.add_argument("--aprovar", metavar="NOME", required=True,
        help="aprovação humana registrada antes da execução")
    o.add_argument("--executar", action="store_true",
        help="executa de verdade no Kali; sem esta flag é dry-run")

    w = sub.add_parser("web", help="checagem TLS/HTTP/DNS autorizada (dry-run por padrão)")
    w.add_argument("--perfil", required=True, choices=sorted(PERFIS_WEB))
    w.add_argument("--alvo", required=True, help="domínio exato dentro do escopo autorizado")
    w.add_argument("--autorizacao-ref", required=True)
    w.add_argument("--autorizante", required=True)
    w.add_argument("--escopo", required=True, help="alvos autorizados separados por vírgula")
    w.add_argument("--janela-inicio", help="ISO 8601 com timezone (padrão: janela automática)")
    w.add_argument("--janela-fim", help="ISO 8601 com timezone")
    w.add_argument("--aprovar", metavar="NOME", required=True)
    w.add_argument("--seletor-dkim", default="default")
    w.add_argument("--executar", action="store_true", help="executa de verdade; sem a flag é dry-run")
    i = sub.add_parser("iniciar", help="comando único: demo + CVE + varredura autorizada (janela automática)")
    i.add_argument("--perfil", default="nmap-servicos", choices=sorted(ALLOWLIST))
    i.add_argument("--alvo", required=True)
    i.add_argument("--autorizacao-ref", required=True)
    i.add_argument("--autorizante", required=True)
    i.add_argument("--escopo", required=True, help="alvos autorizados separados por vírgula")
    i.add_argument("--aprovar", metavar="NOME", required=True)
    i.add_argument("--executar", action="store_true", help="executa de verdade; sem a flag é dry-run")
    i.add_argument("--web", help="etapa opcional: perfis web separados por vírgula (tls,http,dns)")
    v = sub.add_parser("voz", help="voz local gratuita: frase vira plano governado, confirma, executa e fala o resumo")
    v.add_argument("frase", nargs="?", help='ex.: "iniciar varredura no 192.168.1.5" (sem frase, pergunta)')
    v.add_argument("--autorizacao-ref", required=True)
    v.add_argument("--autorizante", required=True)
    v.add_argument("--escopo", required=True, help="alvos autorizados separados por vírgula")
    v.add_argument("--aprovar", metavar="NOME", required=True)
    v.add_argument("--confirmar", action="store_true", help="confirmação explícita do plano (sem ela, pergunta SIM)")
    v.add_argument("--executar", action="store_true", help="executa de verdade; sem a flag é dry-run")
    v.add_argument("--sem-voz", action="store_true", help="não sintetiza voz, só texto")
    v.add_argument("--audio", help="arquivo .wav p/ transcrição local Vosk/Whisper (fallback texto)")
    v.add_argument("--microfone", type=float, metavar="SEGUNDOS",
                   help="grava do microfone direto (sounddevice local opcional)")
    au = sub.add_parser("autonomo", help="autonomia governada: agenda, coleta, compara antes/depois, fala e reporta (dry-run padrão)")
    au.add_argument("--agora", action="store_true", help="roda uma rodada agora (teste)")
    au.add_argument("--agendar", action="store_true", help="imprime cron/systemd/schtasks do plano (não instala)")
    au.add_argument("--historico", action="store_true", help="mostra memória/resumo do cliente")
    au.add_argument("--cliente", required=True)
    au.add_argument("--alvos", required=True, help="alvos aprovados separados por vírgula")
    au.add_argument("--perfis", default="nmap-servicos,tls,http,dns",
                    help="perfis da allowlist separados por vírgula")
    au.add_argument("--autorizacao-ref", required=True)
    au.add_argument("--autorizante", required=True)
    au.add_argument("--escopo", required=True, help="alvos autorizados separados por vírgula")
    au.add_argument("--aprovar", metavar="NOME", required=True)
    au.add_argument("--frequencia", default="diaria", choices=["diaria", "semanal"])
    au.add_argument("--hora", default="03:00")
    au.add_argument("--dia-semana", default="seg")
    au.add_argument("--seletor-dkim", default="default")
    au.add_argument("--executar", action="store_true", help="coleta real; sem a flag é dry-run")
    au.add_argument("--confirmar-novos", action="store_true",
                    help="aprova alvo/perfil novo fora do plano/memória (freio humano)")
    au.add_argument("--globalsoc", metavar="ARQUIVO",
                    help="export local JSON/CSV do GlobalSOC p/ priorizar junto")
    au.add_argument("--globalsoc-ao-vivo", action="store_true",
                    help="consulta a API local do GlobalSOC rodando "
                         "(offline = declara indisponível, não inventa)")
    au.add_argument("--globalsoc-url", default="",
                    help="URL do GlobalSOC (padrão DEXX_GLOBALSOC_URL ou "
                         "http://127.0.0.1:8000); token só via "
                         "DEXX_GLOBALSOC_TOKEN")
    au.add_argument("--logs", metavar="CAMINHOS",
                    help="logs locais p/ varrer junto (arquivos/pastas "
                         "separados por vírgula: auth.log, syslog, "
                         "journal exportado, Windows texto)")
    au.add_argument("--siem-edr", metavar="CAMINHOS",
                    help="exports SIEM/EDR locais p/ ingerir junto "
                         "(arquivos/pastas separados por vírgula: "
                         "JSON/JSONL, Wazuh, CEF, syslog, Defender/"
                         "Sysmon texto)")
    au.add_argument("--relatorio", metavar="ARQUIVO",
                    help="salva o relatório da rodada neste arquivo")
    au.add_argument("--assinar", action="store_true",
                    help="assina o relatório com HMAC local (chave em ~/.dexx-agente-soc)")
    au.add_argument("--sem-voz", action="store_true", help="não fala o resumo, só texto")
    au.add_argument("--painel", metavar="ARQUIVO.html",
                    help="gera painel visual local HTML da rodada")
    au.add_argument("--webhook", action="store_true",
                    help="envia alerta alto/crítico ao webhook da env "
                         "DEXX_ALERTA_WEBHOOK_URL")
    au.add_argument("--diretorio", default=str(DIR_PADRAO),
                    help="pasta local de rodadas/memória/chave")
    lg = sub.add_parser("logs", help="varredura de logs locais: força bruta SSH/RDP, sucesso após falhas, usuário novo, sudo, serviço/porta, erro TLS")
    lg.add_argument("caminhos", nargs="+",
                    help="arquivo(s)/pasta(s) de log acessível(is) onde o agente roda")
    lg.add_argument("--autorizacao-ref", required=True,
                    help="referência da autorização do dono dos logs")
    lg.add_argument("--aprovar", metavar="NOME", required=True)
    lg.add_argument("--limite-falhas", type=int, default=5,
                    help="falhas na janela p/ alertar força bruta (padrão 5)")
    lg.add_argument("--janela-minutos", type=int, default=10)
    lg.add_argument("--tempo-real", action="store_true",
                    help="vigia o arquivo (tail -f próprio) e alerta na "
                         "hora quando padrão novo aparece; Ctrl+C para")
    lg.add_argument("--desde-inicio", action="store_true",
                    help="tempo real desde o início do arquivo (padrão: "
                         "do fim, só linha nova alerta)")
    lg.add_argument("--intervalo", type=float, default=0.5,
                    help="segundos entre leituras no tempo real (padrão 0.5)")
    lg.add_argument("--duracao", type=float,
                    help="para sozinho após N segundos (demo/teste)")
    lg.add_argument("--falar", action="store_true",
                    help="fala alerta ALTO/CRÍTICO com a voz local "
                         "(espeak-ng/SAPI; sem motor, segue em texto)")
    lg.add_argument("--sem-acessos", action="store_true",
                    help="tempo real sem imprimir cada acesso web "
                         "(só alertas); padrão mostra IP/método/página/status")
    lg.add_argument("--webhook", action="store_true",
                    help="alerta no celular via webhook da env "
                         "DEXX_ALERTA_WEBHOOK_URL (token só por env)")
    lg.add_argument("--painel", metavar="ARQUIVO.html",
                    help="gera painel visual local HTML dos achados")
    se = sub.add_parser("siem-edr", help="ingestão de alertas SIEM/EDR exportados (JSON/JSONL, Wazuh, CEF, syslog, Defender/Sysmon texto): malware/ransomware, LSASS, persistência, PowerShell codificado, LOLBin, novo admin, EDR adulterado")
    se.add_argument("caminhos", nargs="+",
                    help="arquivo(s)/pasta(s) de export acessível(is) onde o agente roda")
    se.add_argument("--autorizacao-ref", required=True,
                    help="referência da autorização do dono dos alertas")
    se.add_argument("--aprovar", metavar="NOME", required=True)
    se.add_argument("--limite-repetidos", type=int, default=5,
                    help="alertas no mesmo host/usuário p/ alertar "
                         "repetição (padrão 5)")
    se.add_argument("--webhook", action="store_true",
                    help="alerta no celular via webhook da env "
                         "DEXX_ALERTA_WEBHOOK_URL (token só por env)")
    se.add_argument("--painel", metavar="ARQUIVO.html",
                    help="gera painel visual local HTML dos achados")
    ct = sub.add_parser("catalogo", help="catálogo governado de ferramentas Kali por categoria (descoberta, varredura, web, TLS, DNS, SMB/LDAP, wireless, logs, SIEM/EDR, threat intel, OSINT, forense, relatorio): só inventário local PATH+versão, nada executa contra alvo; sqlmap/hydra/john/hashcat/metasploit = somente lab pessoal")
    ct.add_argument("--categoria", help="filtra uma categoria: " + ", ".join(CATEGORIAS))
    ct.add_argument("--json", action="store_true", help="saída JSON")
    ct.add_argument("--sem-versao", action="store_true",
                    help="não consulta versão (só presença no PATH)")
    gv = sub.add_parser("globalsoc-ao-vivo", help="consulta a API local do GlobalSOC rodando e prioriza CVE (offline declara indisponível)")
    gv.add_argument("--url", default="",
                    help="padrão DEXX_GLOBALSOC_URL ou http://127.0.0.1:8000")
    gv.add_argument("--timeout", type=float, default=5.0)
    gv.add_argument("--limite", type=int, default=10)
    pt = sub.add_parser("pentest", help="teste de segurança com perfil fixo (nmap/nuclei/ffuf): executa de verdade, salva evidência com SHA-256 e gera relatório PT-BR da saída real")
    pt.add_argument("--perfil", default="reconhecimento",
                    choices=sorted(PERFIS_PENTEST))
    pt.add_argument("--alvo", required=True,
                    help="host/IP, com :porta se precisar (ex.: 127.0.0.1:3000)")
    pt.add_argument("--planejar", action="store_true",
                    help="planejamento sem execução: só lista os comandos")
    pt.add_argument("--evidencias", default="evidencias",
                    help="pasta das evidências (padrão: evidencias/)")
    pt.add_argument("--relatorio", metavar="ARQUIVO",
                    help="salva o relatório Markdown neste arquivo")
    na = sub.add_parser("nmap-arquivo", help="parser estruturado de saída nmap já coletada (arquivo local, nenhuma varredura)")
    na.add_argument("arquivo", help="arquivo com saída -oN do nmap autorizado")
    va = sub.add_parser("verificar-assinatura", help="verifica relatório assinado (HMAC local)")
    va.add_argument("arquivo")
    va.add_argument("--diretorio", default=str(DIR_PADRAO))
    pn = sub.add_parser("painel", help="painel visual local HTML gerado do relatório Markdown (sem servidor)")
    pn.add_argument("relatorio", help="relatório .md já gerado pelo agente")
    pn.add_argument("--saida", default="painel.html")
    cl = sub.add_parser("coletar-logs", help="coleta autorizada de log de outra máquina via SCP (dry-run padrão) ou arquivo entregue")
    cl.add_argument("--host", required=True)
    cl.add_argument("--usuario", required=True)
    cl.add_argument("--caminho-remoto", required=True,
                    help="ex.: /var/log/nginx/access.log")
    cl.add_argument("--destino", required=True, help="arquivo local .log/.txt/.gz")
    cl.add_argument("--porta", type=int, default=22)
    cl.add_argument("--autorizacao-ref", required=True)
    cl.add_argument("--autorizante", required=True)
    cl.add_argument("--escopo", required=True, help="hosts autorizados separados por vírgula")
    cl.add_argument("--aprovar", metavar="NOME", required=True)
    cl.add_argument("--executar", action="store_true",
                    help="executa o SCP por chave; sem a flag é dry-run")
    cl.add_argument("--analisar", action="store_true",
                    help="após coletar, já varre o arquivo com o comando logs")
    cl.add_argument("--painel", metavar="ARQUIVO.html")
    db = sub.add_parser("dashboard", help="central SOC visual local: risco, alertas, acessos linha a linha, SIEM/EDR, catálogo, antes/depois e todos os comandos em cards copy-paste; snapshot HTML ou servidor só localhost")
    db.add_argument("--logs", metavar="CAMINHOS",
                    help="logs locais separados por vírgula (sem isto "
                         "e sem --siem-edr usa os exemplos sintéticos "
                         "rotulados)")
    db.add_argument("--siem-edr", metavar="CAMINHOS",
                    help="exports SIEM/EDR locais separados por vírgula")
    db.add_argument("--saida", default="dashboard.html",
                    help="snapshot HTML (padrão dashboard.html)")
    db.add_argument("--servir", type=int, metavar="PORTA",
                    help="serve ao vivo em localhost nesta porta "
                         "(relê as fontes a cada acesso/refresh)")
    db.add_argument("--host", default="127.0.0.1",
                    help="só localhost (127.0.0.1/localhost/::1); "
                         "outro host é recusado")
    db.add_argument("--refresh", type=int, default=5,
                    help="segundos de refresh no modo --servir "
                         "(padrão 5)")
    db.add_argument("--cliente",
                    help="cliente p/ antes/depois da última rodada")
    db.add_argument("--diretorio", default=str(DIR_PADRAO),
                    help="pasta local de rodadas (antes/depois)")
    db.add_argument("--sem-catalogo", action="store_true",
                    help="não inclui o resumo do catálogo Kali")
    db.add_argument("--autorizacao-ref", required=True,
                    help="referência da autorização do dono dos "
                         "logs/alertas")
    db.add_argument("--aprovar", metavar="NOME", required=True)
    t = sub.add_parser("rastreio", help="rastreio transparente de abertura de e-mail")
    t.add_argument("--registro", default=str(REGISTRO_PADRAO),
        help="arquivo local do registro de rastreio")
    tsub = t.add_subparsers(dest="rcmd", required=True)
    nc = tsub.add_parser("nova-campanha", help="exige base legal e transparência")
    nc.add_argument("nome"); nc.add_argument("--base-legal", required=True)
    nc.add_argument("--transparencia", action="store_true",
        help="destinatário informado de que a abertura pode ser medida")
    tk = tsub.add_parser("token", help="token+pixel de um envio")
    tk.add_argument("campanha"); tk.add_argument("rotulo")
    tk.add_argument("--base-url", required=True)
    tk.add_argument("--validade-dias", type=int)
    rl = tsub.add_parser("relatorio", help="aberturas por campanha")
    rl.add_argument("campanha")
    sv = tsub.add_parser("servir", help="servidor do pixel (exponha atrás de HTTPS)")
    sv.add_argument("--host", default="127.0.0.1"); sv.add_argument("--porta", type=int, default=8765)
    args = p.parse_args(argv)
    if args.cmd == "rastreio":
        registro = RegistroRastreio(args.registro)
        try:
            if args.rcmd == "nova-campanha":
                registro.criar_campanha(args.nome, args.base_legal, args.transparencia)
                print(f"campanha criada: {args.nome}")
            elif args.rcmd == "token":
                token = registro.registrar_envio(args.campanha, args.rotulo, args.validade_dias)
                print(registro.pixel_html(args.base_url, token))
            elif args.rcmd == "relatorio":
                print(registro.relatorio_markdown(args.campanha))
            elif args.rcmd == "servir":
                print(f"pixel em http://{args.host}:{args.porta}/pixel/<token>.gif")
                servir(registro, args.host, args.porta)
        except TrackingBlocked as e:
            print(f"BLOQUEADO: {e}", file=sys.stderr); return 2
        return 0
    if args.cmd == "verificar-assinatura":
        chave = carregar_ou_criar_chave(
            Path(args.diretorio) / "chave-assinatura.key")
        texto = Path(args.arquivo).read_text(encoding="utf-8")
        r = verificar_relatorio(texto, chave)
        print(("ASSINATURA VÁLIDA: " if r["valido"] else "INVÁLIDA: ")
              + r["motivo"])
        return 0 if r["valido"] else 2
    agent = Orchestrator()
    if args.cmd == "catalogo":
        try:
            dados = coletar_catalogo(
                categoria=args.categoria,
                consultar_versao=not args.sem_versao)
        except CatalogoBlocked as e:
            print(f"BLOQUEADO: {e}", file=sys.stderr); return 2
        agent.audit.append("catalogo_consultado", {
            "categoria": args.categoria, **dados["resumo"]})
        print(_json.dumps(dados, ensure_ascii=False, indent=2)
              if args.json else catalogo_texto(dados))
        return 0
    if args.cmd == "pentest":
        try:
            plano = planejar_pentest(args.perfil, args.alvo)
        except PentestErro as e:
            print(f"ERRO: {e}", file=sys.stderr); return 2
        resultado = executar_pentest(
            plano, executar_real=not args.planejar,
            diretorio_evidencias=None if args.planejar else args.evidencias,
            audit=agent.audit)
        texto = relatorio_pentest(resultado)
        print(texto)
        if args.relatorio:
            Path(args.relatorio).write_text(texto, encoding="utf-8")
            print(f"Relatório salvo em {args.relatorio}")
        return 0
    if args.cmd == "nmap-arquivo":
        try:
            texto = Path(args.arquivo).read_text(encoding="utf-8",
                                                 errors="replace")
        except OSError as e:
            print(f"BLOQUEADO: não li o arquivo: {e}", file=sys.stderr)
            return 2
        estruturado = parse_nmap(texto)
        portas = estruturado["portas_abertas"]
        risco, motivos, alertas = avaliar_portas(portas)
        alvo = (estruturado["hosts"][0]["alvo"]
                if estruturado["hosts"] else "arquivo local")
        agent.audit.append("nmap_arquivo", {"arquivo": args.arquivo,
                                            "portas": len(portas),
                                            "risco": risco})
        finding = Finding(
            "offsec", f"Inventário nmap (arquivo local) — {alvo}", risco,
            motivos + [f"ALERTA {a['nivel']}: {a['mensagem']}"
                       for a in alertas],
            {"perfil": "nmap-arquivo", "alvo": alvo, "dry_run": False,
             "portas": portas, "hosts": estruturado["hosts"],
             "alertas": alertas},
            ["Confrontar com o inventário esperado; fechar o desnecessário."])
        print(agent.report([finding]))
        return 0
    if args.cmd == "painel":
        try:
            destino = painel_de_relatorio(args.relatorio, args.saida)
        except (OSError, ValueError) as e:
            print(f"BLOQUEADO: {e}", file=sys.stderr); return 2
        agent.audit.append("painel_gerado", {"relatorio": args.relatorio,
                                             "painel": str(destino)})
        print(f"Painel local gerado: {destino} (abra no navegador, "
              "sem servidor externo)")
        return 0
    if args.cmd == "dashboard":
        coleta = dict(
            logs=[x.strip() for x in (args.logs or "").split(",")
                  if x.strip()],
            siem_edr=[x.strip() for x in (args.siem_edr or "").split(",")
                      if x.strip()],
            autorizacao_ref=args.autorizacao_ref,
            aprovador=args.aprovar, diretorio=args.diretorio,
            cliente=args.cliente,
            incluir_catalogo=not args.sem_catalogo)
        try:
            if args.servir:
                servir_dashboard(agent, host=args.host,
                                 porta=args.servir,
                                 refresh_segundos=args.refresh,
                                 **coleta)
                return 0
            dados = coletar_dados_dashboard(agent, **coleta)
            destino = salvar_dashboard(dados, args.saida)
        except (DashboardBlocked, LogsBlocked, SiemEdrBlocked,
                OSError) as e:
            print(f"BLOQUEADO: {e}", file=sys.stderr); return 2
        print(f"Dashboard SOC local gerado: {destino} "
              f"(risco máximo {dados['risco_max']}/100, "
              f"{dados['total_alertas']} alerta(s), "
              f"{len(dados['acessos'])} acesso(s)/erro(s) web"
              + (", EXEMPLO SINTÉTICO" if dados["sintetico"] else "")
              + "). Abra no navegador; snapshot estático — p/ ao "
              "vivo use --servir PORTA (só localhost).")
        return 0
    if args.cmd == "coletar-logs":
        plano = PlanoColeta(
            host=args.host, usuario=args.usuario,
            caminho_remoto=args.caminho_remoto, destino_local=args.destino,
            autorizacao_ref=args.autorizacao_ref,
            autorizante=args.autorizante,
            escopo=[x.strip() for x in args.escopo.split(",") if x.strip()],
            aprovador=args.aprovar, porta=args.porta)
        try:
            finding = executar_coleta(agent, plano, executar=args.executar)
            findings = [finding]
            if args.executar and args.analisar:
                findings += findings_logs(
                    agent, [args.destino],
                    autorizacao_ref=args.autorizacao_ref,
                    aprovador=args.aprovar)
            if args.painel:
                salvar_painel(findings, args.painel)
                print(f"Painel local gerado: {args.painel}")
        except (ColetaBlocked, LogsBlocked, ValueError) as e:
            print(f"BLOQUEADO: {e}", file=sys.stderr); return 2
        print(agent.report(findings))
        return 0
    if args.cmd == "logs":
        webhook_fn = None
        if args.webhook:
            try:
                # valida env sem enviar nada (risco 0 = ignorado)
                enviar_alerta_webhook(Finding("logs", "validação", 0))
            except WebhookBlocked as e:
                print(f"BLOQUEADO: {e}", file=sys.stderr); return 2
            webhook_fn = enviar_alerta_webhook
        if args.tempo_real:
            try:
                monitorar_logs_tempo_real(
                    agent, args.caminhos,
                    autorizacao_ref=args.autorizacao_ref,
                    aprovador=args.aprovar,
                    limite_falhas=args.limite_falhas,
                    janela_minutos=args.janela_minutos,
                    intervalo=args.intervalo, duracao=args.duracao,
                    desde_inicio=args.desde_inicio,
                    mostrar_acessos=not args.sem_acessos,
                    webhook_fn=webhook_fn,
                    falar_fn=falar if args.falar else None)
            except LogsBlocked as e:
                print(f"BLOQUEADO: {e}", file=sys.stderr); return 2
            except KeyboardInterrupt:
                print("\nMonitoramento interrompido (Ctrl+C).")
            return 0
        try:
            findings = findings_logs(
                agent, args.caminhos,
                autorizacao_ref=args.autorizacao_ref,
                aprovador=args.aprovar,
                limite_falhas=args.limite_falhas,
                janela_minutos=args.janela_minutos)
        except LogsBlocked as e:
            print(f"BLOQUEADO: {e}", file=sys.stderr); return 2
        print(agent.report(findings))
        if webhook_fn:
            for f in findings[1:]:
                r = webhook_fn(f)
                if not r.get("ignorado"):
                    agent.audit.append("logs_webhook", {
                        "titulo": f.title, "risco": f.risk,
                        **{k: r.get(k) for k in
                           ("enviado", "status", "erro", "destino_host")}})
                    print("📲 Webhook entregue." if r.get("enviado")
                          else f"⚠️ Webhook NÃO entregou: {r.get('erro')}")
        if args.painel:
            try:
                salvar_painel(findings, args.painel)
            except (OSError, ValueError) as e:
                print(f"BLOQUEADO: {e}", file=sys.stderr); return 2
            print(f"Painel local gerado: {args.painel}")
        return 0
    if args.cmd == "siem-edr":
        webhook_fn = None
        if args.webhook:
            try:
                enviar_alerta_webhook(Finding("siem_edr", "validação", 0))
            except WebhookBlocked as e:
                print(f"BLOQUEADO: {e}", file=sys.stderr); return 2
            webhook_fn = enviar_alerta_webhook
        try:
            findings = findings_siem_edr(
                agent, args.caminhos,
                autorizacao_ref=args.autorizacao_ref,
                aprovador=args.aprovar,
                limite_repetidos=args.limite_repetidos)
        except SiemEdrBlocked as e:
            print(f"BLOQUEADO: {e}", file=sys.stderr); return 2
        print(agent.report(findings))
        if webhook_fn:
            for f in findings[1:]:
                r = webhook_fn(f)
                if not r.get("ignorado"):
                    agent.audit.append("siem_edr_webhook", {
                        "titulo": f.title, "risco": f.risk,
                        **{k: r.get(k) for k in
                           ("enviado", "status", "erro", "destino_host")}})
                    print("📲 Webhook entregue." if r.get("enviado")
                          else f"⚠️ Webhook NÃO entregou: {r.get('erro')}")
        if args.painel:
            try:
                salvar_painel(findings, args.painel)
            except (OSError, ValueError) as e:
                print(f"BLOQUEADO: {e}", file=sys.stderr); return 2
            print(f"Painel local gerado: {args.painel}")
        return 0
    if args.cmd == "globalsoc-ao-vivo":
        try:
            findings = findings_globalsoc_ao_vivo(
                agent, base_url=args.url or None, timeout=args.timeout,
                limite=args.limite)
        except GlobalSocBlocked as e:
            print(f"BLOQUEADO: {e}", file=sys.stderr); return 2
        print(agent.report(findings))
        return 0
    if args.cmd == "autonomo":
        plano = PlanoAutonomo(
            cliente=args.cliente,
            alvos=[x.strip() for x in args.alvos.split(",") if x.strip()],
            perfis=[x.strip() for x in args.perfis.split(",") if x.strip()],
            autorizacao_ref=args.autorizacao_ref,
            autorizante=args.autorizante,
            escopo=[x.strip() for x in args.escopo.split(",") if x.strip()],
            aprovador=args.aprovar, frequencia=args.frequencia,
            hora=args.hora, dia_semana=args.dia_semana,
            executar=args.executar, seletor_dkim=args.seletor_dkim,
            logs=[x.strip() for x in (args.logs or "").split(",")
                  if x.strip()],
            siem_edr=[x.strip() for x in (args.siem_edr or "").split(",")
                      if x.strip()],
            globalsoc_ao_vivo=args.globalsoc_ao_vivo,
            globalsoc_url=args.globalsoc_url)
        memoria = MemoriaCliente(args.diretorio, args.cliente)
        try:
            if args.agendar:
                print("# cron (Kali/Linux) — cole com: crontab -e")
                print(gerar_cron(plano))
                print("\n# systemd --user — salve as units e: "
                      "systemctl --user enable --now dexx-agente-soc.timer")
                for nome, conteudo in gerar_systemd(plano).items():
                    print(f"# --- {nome} ---\n{conteudo}")
                print("# Windows (Agendador de Tarefas):")
                print(gerar_schtasks(plano))
                return 0
            if args.historico:
                print(memoria.resumo_texto())
                return 0
            if not args.agora:
                print("Use --agora (rodada de teste), --agendar ou "
                      "--historico.", file=sys.stderr)
                return 2
            registro = RegistroRodadas(Path(args.diretorio) / "rodadas.json")
            extras = findings_globalsoc(agent, args.globalsoc) \
                if args.globalsoc else []
            if plano.logs:
                extras += findings_logs(
                    agent, plano.logs,
                    autorizacao_ref=plano.autorizacao_ref,
                    aprovador=plano.aprovador)
            if plano.siem_edr:
                extras += findings_siem_edr(
                    agent, plano.siem_edr,
                    autorizacao_ref=plano.autorizacao_ref,
                    aprovador=plano.aprovador)
            if plano.globalsoc_ao_vivo:
                extras += findings_globalsoc_ao_vivo(
                    agent, base_url=plano.globalsoc_url or None)
            resultado = executar_rodada(
                agent, plano, registro,
                confirmar_novos=args.confirmar_novos,
                memoria=memoria.carregar(), extras=extras)
            extras = []  # já entraram na rodada (antes/depois)
            memoria.registrar_plano_e_rodada(plano, resultado["rodada"])
            texto = relatorio_rodada(agent, resultado, extras=extras)
            if args.assinar:
                chave = carregar_ou_criar_chave(
                    Path(args.diretorio) / "chave-assinatura.key")
                texto = assinar_relatorio(texto, chave)
            print(texto)
            if args.relatorio:
                Path(args.relatorio).write_text(texto, encoding="utf-8")
                print(f"Relatório salvo em {args.relatorio}"
                      + (" (assinado)" if args.assinar else ""))
            if args.painel:
                salvar_painel(resultado["findings"], args.painel,
                              titulo=f"DEXX Agente SOC — {args.cliente}")
                print(f"Painel local gerado: {args.painel}")
            if args.webhook:
                for f in resultado["findings"]:
                    try:
                        r = enviar_alerta_webhook(f)
                    except WebhookBlocked as e:
                        print(f"⚠️ Webhook bloqueado: {e}",
                              file=sys.stderr)
                        break
                    if not r.get("ignorado"):
                        agent.audit.append("autonomo_webhook", {
                            "titulo": f.title, "risco": f.risk,
                            **{k: r.get(k) for k in
                               ("enviado", "status", "erro",
                                "destino_host")}})
                        print("📲 Webhook entregue." if r.get("enviado")
                              else f"⚠️ Webhook NÃO entregou: {r.get('erro')}")
            resumo = resumo_rodada(resultado)
            if args.sem_voz:
                print(f"Resumo: {resumo}")
            else:
                voz = falar(resumo)
                print(f"Resumo {'falado' if voz.get('falado') else 'em texto'} "
                      f"[{voz['metodo']}]: {resumo}")
                if voz.get("erro"):
                    print(f"Erro de voz: {voz['erro']}", file=sys.stderr)
            return 0
        except (AutonomoBlocked, OffSecBlocked, GlobalSocBlocked,
                LogsBlocked, SiemEdrBlocked) as e:
            print(f"BLOQUEADO: {e}", file=sys.stderr); return 2
    findings = []
    if args.cmd == "demo":
        r = agent.analyze_message(
            "URGENTE conta bloqueada, clique aqui https://bit.ly/exemplo e faça o pix agora mesmo")
        findings.append(r["finding"])
        findings.append(agent.prioritize_cve("CVE-2026-12345", cvss=9.8, epss=0.92, kev=True))
    elif args.cmd == "analisar":
        findings.append(agent.analyze_message(args.texto)["finding"])
    elif args.cmd == "cve":
        findings.append(agent.prioritize_cve(args.cve, args.cvss, args.epss, args.kev))
    elif args.cmd == "hunt":
        if args.aprovar:
            agent.approve("hunt", args.aprovar)
        try:
            findings.append(agent.hunt(args.username))
        except ApprovalRequired as e:
            print(f"BLOQUEADO: {e}", file=sys.stderr); return 2
    elif args.cmd == "offsec":
        auth = Authorization(
            referencia=args.autorizacao_ref, autorizante=args.autorizante,
            escopo=[x.strip() for x in args.escopo.split(",") if x.strip()],
            janela_inicio=datetime.fromisoformat(args.janela_inicio),
            janela_fim=datetime.fromisoformat(args.janela_fim), escrita=True)
        try:
            findings.append(agent.offsec_scan(
                args.perfil, args.alvo, auth, args.aprovar,
                executar=args.executar))
        except OffSecBlocked as e:
            print(f"BLOQUEADO: {e}", file=sys.stderr); return 2

    elif args.cmd == "web":
        escopo = [x.strip() for x in args.escopo.split(",") if x.strip()]
        if args.janela_inicio and args.janela_fim:
            auth = Authorization(referencia=args.autorizacao_ref,
                autorizante=args.autorizante, escopo=escopo,
                janela_inicio=datetime.fromisoformat(args.janela_inicio),
                janela_fim=datetime.fromisoformat(args.janela_fim), escrita=True)
        else:
            auth = autorizacao_janela_automatica(args.autorizacao_ref,
                                                 args.autorizante, escopo)
        try:
            opcoes = {"seletor": args.seletor_dkim} if args.perfil == "dns" else {}
            findings.append(agent.web_check(args.perfil, args.alvo, auth,
                args.aprovar, executar=args.executar, **opcoes))
        except OffSecBlocked as e:
            print(f"BLOQUEADO: {e}", file=sys.stderr); return 2
    elif args.cmd == "iniciar":
        auth = autorizacao_janela_automatica(
            args.autorizacao_ref, args.autorizante,
            [x.strip() for x in args.escopo.split(",") if x.strip()])
        try:
            web = [x.strip() for x in (args.web or "").split(",") if x.strip()]
            findings = agent.iniciar(args.alvo, auth, args.aprovar,
                                     executar=args.executar, perfil=args.perfil,
                                     web=web)
        except OffSecBlocked as e:
            print(f"BLOQUEADO: {e}", file=sys.stderr); return 2
    elif args.cmd == "voz":
        try:
            if args.microfone:
                destino = str(DIR_PADRAO / "comando-voz.wav")
                DIR_PADRAO.mkdir(parents=True, exist_ok=True)
                frase = transcrever_audio(
                    gravar_microfone(args.microfone, destino))
            elif args.audio:
                frase = transcrever_audio(args.audio)
            else:
                frase = ouvir(args.frase)
        except VozBlocked as e:
            print(f"BLOQUEADO: {e}", file=sys.stderr); return 2
        try:
            plano = parse_frase(frase)
        except VozBlocked as e:
            print(f"BLOQUEADO: {e}", file=sys.stderr); return 2
        print(f"Plano governado: {plano['perfil']} em {plano['alvo']} "
              f"({'EXECUTAR' if args.executar else 'dry-run, nenhum pacote'})")
        confirmar = args.confirmar or input(
            "Confirmar execução deste plano? Digite SIM: ").strip().upper() == "SIM"
        auth = autorizacao_janela_automatica(
            args.autorizacao_ref, args.autorizante,
            [x.strip() for x in args.escopo.split(",") if x.strip()])
        try:
            r = executar_frase(
                agent, frase, auth, args.aprovar, confirmar=confirmar,
                executar=args.executar,
                falar_fn=(lambda t: {"falado": False, "metodo": "texto (--sem-voz)", "texto": t})
                if args.sem_voz else falar)
        except (VozBlocked, OffSecBlocked) as e:
            print(f"BLOQUEADO: {e}", file=sys.stderr); return 2
        findings.append(r["finding"])
        if r["voz"].get("falado"):
            print(f"Resumo falado [{r['voz']['metodo']}]: {r['resumo']}")
        else:
            print(f"Resumo em texto [{r['voz']['metodo']}]: {r['resumo']}")
            if r["voz"].get("erro"):
                print(f"Erro de voz: {r['voz']['erro']}", file=sys.stderr)
            if r["voz"].get("dica"):
                print(r["voz"]["dica"], file=sys.stderr)
    print(agent.report(findings))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

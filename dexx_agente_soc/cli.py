from __future__ import annotations
import argparse, sys
from datetime import datetime
from .orchestrator import Orchestrator, ApprovalRequired
from .offsec import (Authorization, OffSecBlocked, ALLOWLIST,
                     autorizacao_janela_automatica)
from .webchecks import PERFIS_WEB
from .voz import VozBlocked, executar_frase, falar, ouvir, parse_frase
from .tracking import RegistroRastreio, TrackingBlocked, servir
from pathlib import Path
REGISTRO_PADRAO = Path.home() / '.dexx-agente-soc' / 'rastreio.json'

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
    agent = Orchestrator()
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
        frase = ouvir(args.frase)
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

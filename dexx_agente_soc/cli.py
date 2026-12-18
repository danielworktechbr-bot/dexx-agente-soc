from __future__ import annotations
import argparse, sys
from datetime import datetime
from .orchestrator import Orchestrator, ApprovalRequired
from .offsec import Authorization, OffSecBlocked, ALLOWLIST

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
    args = p.parse_args(argv)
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
    print(agent.report(findings))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

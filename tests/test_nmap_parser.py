import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from datetime import datetime, timedelta, timezone
from dexx_agente_soc import Orchestrator
from dexx_agente_soc.offsec import Authorization
from dexx_agente_soc.nmap_parser import (parse_nmap, avaliar_portas,
    risco_porta, tabela_portas_markdown, comparar_portas)
from dexx_agente_soc.autonomo import (PlanoAutonomo, RegistroRodadas,
    comparar_rodadas, executar_rodada, relatorio_rodada, resumo_rodada)
from dexx_agente_soc.cli import main

SAIDA = """Starting Nmap 7.94 ( https://nmap.org )
Nmap scan report for notebook.local (192.168.1.5)
Host is up (0.0012s latency).
Not shown: 96 closed tcp ports (reset)
PORT     STATE SERVICE       VERSION
22/tcp   open  ssh           OpenSSH 9.6p1 Ubuntu 3ubuntu13
80/tcp   open  http          Apache httpd 2.4.58 ((Ubuntu))
445/tcp  open  microsoft-ds  Samba smbd 4.19.5
3389/tcp open  ms-wbt-server Microsoft Terminal Services
9999/tcp open  unknown
53/udp   open|filtered domain
MAC Address: AA:BB:CC:DD:EE:FF (Fabricante)
Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel
Nmap done: 1 IP address (1 host up) scanned in 2.31 seconds
"""
AGORA = datetime.now(timezone.utc)


def test_parser_estrutura_host_portas_versoes():
    r = parse_nmap(SAIDA)
    assert r["total_abertas"] == 5  # open|filtered NÃO vira aberta
    host = r["hosts"][0]
    assert host["hostname"] == "notebook.local" and host["ip"] == "192.168.1.5"
    assert host["status"] == "up" and "96 closed" in host["nao_mostradas"]
    por_porta = {p["porta"]: p for p in r["portas_abertas"]}
    assert por_porta[22]["servico"] == "ssh"
    assert por_porta[22]["versao"].startswith("OpenSSH 9.6p1")
    assert por_porta[80]["versao"] == "Apache httpd 2.4.58 ((Ubuntu))"
    assert por_porta[9999]["versao"] == ""  # não inventa versão


def test_risco_por_porta_sensivel_e_desconhecida():
    assert risco_porta(445, "microsoft-ds", "Samba")[0] >= 85
    assert risco_porta(3389, "ms-wbt-server", "RDP")[0] >= 80
    assert risco_porta(443, "https", "nginx")[0] <= 25
    risco, sinal, _ = risco_porta(9999, "unknown", "")
    assert risco >= 55 and "não identificado" in sinal
    # serviço sensível em porta não-padrão também alerta
    assert risco_porta(13306, "mysql", "8.0")[0] >= 85


def test_avaliar_portas_agregado_e_alertas():
    portas = parse_nmap(SAIDA)["portas_abertas"]
    risco, motivos, alertas = avaliar_portas(portas)
    assert risco >= 85 and any("445" in m for m in motivos)
    assert {a["porta"] for a in alertas} >= {"445/tcp", "3389/tcp"}
    risco0, motivos0, alertas0 = avaliar_portas([])
    assert risco0 == 10 and alertas0 == [] and "Nenhuma porta" in motivos0[0]


def test_tabela_markdown_visual_e_escape():
    tabela = tabela_portas_markdown(parse_nmap(SAIDA)["portas_abertas"])
    assert "| Porta | Serviço | Versão | Risco | Sinal |" in tabela
    assert "445/tcp" in tabela and "🔴" in tabela
    assert "não identificada" in tabela
    assert "nenhuma porta aberta" in tabela_portas_markdown([])


def test_comparar_portas_nova_fechada_versao():
    antes = parse_nmap(SAIDA)["portas_abertas"]
    depois_txt = SAIDA.replace(
        "22/tcp   open  ssh           OpenSSH 9.6p1 Ubuntu 3ubuntu13",
        "22/tcp   open  ssh           OpenSSH 10.0 Ubuntu").replace(
        "80/tcp   open  http          Apache httpd 2.4.58 ((Ubuntu))\n", ""
        ).replace("9999/tcp open  unknown",
                  "6379/tcp open  redis         Redis 7.2.4")
    agora = parse_nmap(depois_txt)["portas_abertas"]
    diff = comparar_portas(antes, agora)
    assert [p["porta"] for p in diff["novas"]] == [6379]
    assert {p["porta"] for p in diff["fechadas"]} == {80, 9999}
    assert diff["mudancas"] and "OpenSSH 10.0" in diff["mudancas"][0]["agora"]
    niveis = {(a["nivel"], a["tipo"]) for a in diff["alertas"]}
    assert ("ALTO", "porta_nova") in niveis       # Redis novo = ALTO
    assert ("POSITIVO", "porta_fechada") in niveis
    assert ("ATENÇÃO", "versao_mudou") in niveis


def _auth():
    return Authorization(referencia="LAB-PROPRIO",
                         autorizante="Daniel Medeiros",
                         escopo=["192.168.1.5"],
                         janela_inicio=AGORA - timedelta(hours=1),
                         janela_fim=AGORA + timedelta(hours=1), escrita=True)


class _Proc:
    def __init__(self, stdout):
        self.stdout, self.returncode = stdout, 0


def test_offsec_executar_usa_parser_e_alerta():
    agente = Orchestrator()
    f = agente.offsec_scan("nmap-servicos", "192.168.1.5", _auth(), "Daniel",
                           executar=True, runner=lambda argv: _Proc(SAIDA))
    assert f.risk >= 85
    assert len(f.evidence["portas"]) == 5
    assert any("ALERTA" in r and "445" in r for r in f.reasons)
    rel = agente.report([f])
    assert "Portas/serviços (parser estruturado)" in rel
    assert "| 445/tcp | microsoft-ds |" in rel


def test_offsec_sem_portas_risco_baixo():
    saida = ("Nmap scan report for 192.168.1.5\nHost is up.\n"
             "All 100 scanned ports on 192.168.1.5 are in ignored states.\n")
    f = Orchestrator().offsec_scan("nmap-servicos", "192.168.1.5", _auth(),
                                   "Daniel", executar=True,
                                   runner=lambda argv: _Proc(saida))
    assert f.risk == 10 and f.evidence["portas"] == []


def test_alertas_mudanca_risco_rodadas():
    antes = {"itens": [{"chave": "a|nmap-servicos", "risco": 10,
                        "sinais": [], "portas": []}]}
    agora = {"itens": [{"chave": "a|nmap-servicos", "risco": 85,
                        "sinais": ["novo"],
                        "portas": parse_nmap(SAIDA)["portas_abertas"]}]}
    comp = comparar_rodadas(antes, agora)
    assert any(a["nivel"] == "ALTO" and "SUBIU" in a["mensagem"]
               for a in comp["alertas"])
    assert any("Porta NOVA" in a["mensagem"] for a in comp["alertas"])
    assert "ALTO" in comp["resumo"]


def test_relatorio_visual_antes_depois_e_alertas(tmp_path):
    agente, reg = Orchestrator(), RegistroRodadas(tmp_path / "r.json")
    plano = PlanoAutonomo(cliente="Lab", alvos=["192.168.1.5"],
                          perfis=["nmap-servicos"],
                          autorizacao_ref="LAB-PROPRIO",
                          autorizante="Daniel Medeiros",
                          escopo=["192.168.1.5"], aprovador="Daniel Medeiros",
                          executar=True)
    limpo = "Nmap scan report for 192.168.1.5\nHost is up.\n"
    r1 = executar_rodada(agente, plano, reg,
                         runner_offsec=lambda argv: _Proc(limpo))
    r2 = executar_rodada(agente, plano, reg,
                         runner_offsec=lambda argv: _Proc(SAIDA))
    texto = relatorio_rodada(agente, r2)
    assert "| Checagem | Antes | Agora | Δ risco | Estado |" in texto
    assert "🔴 piorou" in texto
    assert "## Alertas de mudança" in texto and "**ALTO**" in texto
    assert "| 445/tcp | microsoft-ds |" in texto
    assert "alerta(s) alto(s)" in resumo_rodada(r2)
    assert r1["comparacao"]["primeira_rodada"] is True


def test_cli_nmap_arquivo_local(tmp_path, capsys=None):
    arquivo = tmp_path / "saida-nmap.txt"
    arquivo.write_text(SAIDA, encoding="utf-8")
    assert main(["nmap-arquivo", str(arquivo)]) == 0
    assert main(["nmap-arquivo", str(tmp_path / "nao-existe.txt")]) == 2

import sys, pathlib, json
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from datetime import datetime, timedelta, timezone
import pytest
from dexx_agente_soc.tracking import (PIXEL_GIF, RegistroRastreio,
                                      TrackingBlocked, aplicacao_wsgi)

AGORA = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)


def registro(tmp_path):
    r = RegistroRastreio(tmp_path / "rastreio.json")
    r.criar_campanha("validacao", base_legal="consentimento",
                     transparencia=True)
    return r


def test_sem_base_legal_bloqueia(tmp_path):
    r = RegistroRastreio(tmp_path / "r.json")
    with pytest.raises(TrackingBlocked):
        r.criar_campanha("c", base_legal="", transparencia=True)


def test_sem_transparencia_bloqueia(tmp_path):
    r = RegistroRastreio(tmp_path / "r.json")
    with pytest.raises(TrackingBlocked):
        r.criar_campanha("c", base_legal="consentimento",
                         transparencia=False)


def test_token_unico_por_envio_e_so_hash_no_registro(tmp_path):
    r = registro(tmp_path)
    t1 = r.registrar_envio("validacao", "empresa-a")
    t2 = r.registrar_envio("validacao", "empresa-b")
    assert t1 != t2
    bruto = (tmp_path / "rastreio.json").read_text(encoding="utf-8")
    assert t1 not in bruto and t2 not in bruto


def test_pixel_html_com_divulgacao(tmp_path):
    r = registro(tmp_path)
    token = r.registrar_envio("validacao", "empresa-a")
    html = r.pixel_html("https://exemplo.local/", token)
    assert f"/pixel/{token}.gif" in html
    assert 'width="1"' in html and "transparente" in html


def test_abertura_registra_so_data_hora_e_contagem(tmp_path):
    r = registro(tmp_path)
    token = r.registrar_envio("validacao", "empresa-a")
    assert r.registrar_abertura(token, quando=AGORA)
    assert r.registrar_abertura(token, quando=AGORA + timedelta(hours=1))
    rel = r.relatorio("validacao")
    assert rel["envios"] == 1
    assert rel["aberturas_unicas"] == 1
    assert rel["aberturas_totais"] == 2
    assert rel["taxa_abertura"] == 1.0
    bruto = (tmp_path / "rastreio.json").read_text(encoding="utf-8").lower()
    for proibido in ("ip", "user_agent", "user-agent", "fingerprint"):
        assert proibido not in bruto


def test_token_desconhecido_nao_registra(tmp_path):
    r = registro(tmp_path)
    r.registrar_envio("validacao", "empresa-a")
    assert not r.registrar_abertura("token-inventado", quando=AGORA)
    assert r.relatorio("validacao")["aberturas_totais"] == 0


def test_token_expirado_nao_registra(tmp_path):
    r = registro(tmp_path)
    token = r.registrar_envio("validacao", "empresa-a", validade_dias=1)
    depois = datetime.now(timezone.utc) + timedelta(days=2)
    assert not r.registrar_abertura(token, quando=depois)


def test_relatorio_por_campanha_com_aviso(tmp_path):
    r = registro(tmp_path)
    t1 = r.registrar_envio("validacao", "empresa-a")
    r.registrar_envio("validacao", "empresa-b")
    r.registrar_abertura(t1, quando=AGORA)
    rel = r.relatorio("validacao")
    assert rel["envios"] == 2 and rel["aberturas_unicas"] == 1
    assert rel["taxa_abertura"] == 0.5
    md = r.relatorio_markdown("validacao")
    assert "empresa-a" in md and "não é prova absoluta" in md


def test_wsgi_serve_pixel_e_registra_sem_fingerprint(tmp_path):
    r = registro(tmp_path)
    token = r.registrar_envio("validacao", "empresa-a")
    app = aplicacao_wsgi(r)
    status = {}
    corpo = b"".join(app(
        {"PATH_INFO": f"/pixel/{token}.gif", "REQUEST_METHOD": "GET",
         "REMOTE_ADDR": "203.0.113.9", "HTTP_USER_AGENT": "Teste/1.0"},
        lambda s, h: status.update(status=s, headers=dict(h))))
    assert status["status"].startswith("200")
    assert corpo == PIXEL_GIF and corpo[:6] in (b"GIF89a", b"GIF87a")
    assert "no-store" in status["headers"]["Cache-Control"]
    assert r.relatorio("validacao")["aberturas_totais"] == 1
    bruto = (tmp_path / "rastreio.json").read_text(encoding="utf-8")
    assert "203.0.113.9" not in bruto and "Teste/1.0" not in bruto


def test_wsgi_token_invalido_responde_igual(tmp_path):
    r = registro(tmp_path)
    app = aplicacao_wsgi(r)
    corpo = b"".join(app({"PATH_INFO": "/pixel/qualquer.gif",
                          "REQUEST_METHOD": "GET"},
                         lambda s, h: None))
    assert corpo == PIXEL_GIF
    assert r.relatorio("validacao")["aberturas_totais"] == 0


def test_expurgar_retencao(tmp_path):
    r = registro(tmp_path)
    r.registrar_envio("validacao", "empresa-a")
    depois = datetime.now(timezone.utc) + timedelta(days=31)
    assert r.expurgar(dias=30, quando=depois) == 1
    with pytest.raises(TrackingBlocked):
        r.relatorio("validacao")

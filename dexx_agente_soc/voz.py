"""Voz local gratuita: ele fala, o agente executa governado e fala o resumo.

Limites honestos:
- Síntese: espeak-ng/espeak (Kali/Linux) ou SAPI via PowerShell (Windows),
  voz robótica local, custo zero. Sem motor instalado, cai para texto.
- Reconhecimento: entrada de texto simulando a transcrição (digitar ou
  ditar pelo teclado do sistema). Interface pronta para Vosk/Whisper
  LOCAIS opcionais se o usuário instalar — nenhuma API paga é exigida
  nem chamada por padrão.
- Voz nunca vira comando livre: a frase vira plano governado (allowlist,
  autorização escrita, escopo, janela, aprovação) e exige confirmação
  explícita antes de executar. Sem confirmação/autorização, bloqueia.
"""
from __future__ import annotations
import os, re, shutil, subprocess, sys, unicodedata

class VozBlocked(Exception):
    """Frase/confirmação/autorização insuficiente — nada executa."""

def _normalizar(texto: str) -> str:
    t = unicodedata.normalize("NFKD", (texto or "").lower())
    return "".join(c for c in t if not unicodedata.combining(c))

_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_HOST = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b")

def parse_frase(frase: str) -> dict:
    """'iniciar varredura no 192.168.1.5' -> plano {acao, alvo, perfil}."""
    original = (frase or "").strip()
    t = _normalizar(original)
    if not t:
        raise VozBlocked("frase vazia — diga ex.: 'iniciar varredura no 192.168.1.5'")
    if not any(k in t for k in ("varredura", "varrer", "scan", "nmap", "iniciar")):
        raise VozBlocked(f"não reconheci uma ação governada na frase: {original!r}")
    m = _IP.search(t) or _HOST.search(t)
    if not m:
        raise VozBlocked("não achei alvo (IP/host) na frase — nada executa sem alvo no escopo")
    alvo = m.group(0)
    if _IP.fullmatch(alvo) and any(int(p) > 255 for p in alvo.split(".")):
        raise VozBlocked(f"IP inválido recusado: {alvo}")
    perfil = "nmap-portas" if "porta" in t and "servico" not in t else "nmap-servicos"
    return {"acao": "varredura", "alvo": alvo, "perfil": perfil, "frase": original}

def resumo_falado(findings) -> str:
    """Resumo curto pt-BR para síntese de voz."""
    if not findings:
        return "Nada executado."
    partes = []
    for f in findings:
        partes.append(f"{f.title}. Risco {f.risk} de 100.")
    return " ".join(partes)[:600]

def falar(texto: str, runner=None, plataforma: str | None = None,
          which=shutil.which) -> dict:
    """Fala local gratuita; sem motor, fallback texto (nunca API paga)."""
    plataforma = plataforma or sys.platform
    run = runner or (lambda argv, **kw: subprocess.run(
        argv, timeout=60, shell=False, **kw))
    try:
        if plataforma.startswith("win"):
            if which("powershell") or which("powershell.exe"):
                env = dict(os.environ, DEXX_VOZ_TEXTO=texto)
                script = ("Add-Type -AssemblyName System.Speech; "
                          "$s=New-Object System.Speech.Synthesis.SpeechSynthesizer; "
                          "$s.Speak($env:DEXX_VOZ_TEXTO)")
                run(["powershell", "-NoProfile", "-Command", script], env=env)
                return {"falado": True, "metodo": "sapi-windows", "texto": texto}
        else:
            erros = []
            for motor in ("espeak-ng", "espeak"):
                if not which(motor):
                    continue
                # pt-br nem sempre existe; tenta pt e a voz padrão.
                # Só declara "falado" se o motor sair com código 0 —
                # antes, falha de áudio virava sucesso silencioso.
                for voz in ("pt-br", "pt", None):
                    argv = [motor] + (["-v", voz] if voz else []) + ["--stdin"]
                    r = run(argv, input=texto.encode(),
                            capture_output=True)
                    rc = getattr(r, "returncode", 0) or 0
                    if rc == 0:
                        return {"falado": True, "metodo": motor,
                                "voz": voz or "padrão", "texto": texto}
                    err = getattr(r, "stderr", b"") or b""
                    if isinstance(err, bytes):
                        err = err.decode(errors="replace")
                    erros.append(f"{motor} -v {voz or 'padrão'}: "
                                 f"código {rc} {err.strip()[:200]}".strip())
            if erros:
                return {"falado": False,
                        "metodo": "texto (motor de voz falhou)",
                        "erro": "; ".join(erros),
                        "dica": "teste: espeak-ng -v pt \"teste\"; se der "
                                "erro de áudio, cheque saída/volume "
                                "(pactl info) — o resumo segue em texto",
                        "texto": texto}
    except Exception as e:
        return {"falado": False, "metodo": "texto (motor de voz falhou)",
                "erro": f"{type(e).__name__}: {e}", "texto": texto}
    return {"falado": False, "metodo": "texto (sem motor de voz local)",
            "texto": texto}

def ouvir(frase: str | None = None, input_fn=input) -> str:
    """Transcrição simulada por texto; ditado do teclado do SO também entra aqui."""
    if frase and frase.strip():
        return frase.strip()
    return input_fn("Fale ou digite o comando (ex.: iniciar varredura no 192.168.1.5): ").strip()

def transcrever_audio(caminho: str, vosk_module=None, which=shutil.which,
                      runner=None, modelo: str | None = None) -> str:
    """Reconhecimento LOCAL opcional: Vosk (modelo pt-BR local) ou Whisper
    local instalado pelo usuário. Sem nenhum dos dois, bloqueia com o
    fallback texto — nenhuma API paga é exigida nem chamada."""
    modelo = modelo or os.environ.get("DEXX_VOSK_MODELO")
    if vosk_module is None:
        try:
            import vosk as vosk_module  # opcional, instalado pelo usuário
        except ImportError:
            vosk_module = None
    if vosk_module is not None and modelo:
        import json as _json, wave
        rec = vosk_module.KaldiRecognizer(vosk_module.Model(modelo), 16000)
        partes = []
        with wave.open(caminho, "rb") as wf:
            if wf.getnchannels() != 1 or wf.getsampwidth() != 2:
                raise VozBlocked("áudio deve ser WAV mono 16-bit para o Vosk")
            while True:
                dados = wf.readframes(4000)
                if not dados:
                    break
                if rec.AcceptWaveform(dados):
                    partes.append(_json.loads(rec.Result()).get("text", ""))
        partes.append(_json.loads(rec.FinalResult()).get("text", ""))
        texto = " ".join(p for p in partes if p).strip()
        if not texto:
            raise VozBlocked("Vosk não reconheceu fala no áudio — "
                             "fallback: digite/dite o comando")
        return texto
    if which("whisper"):
        run = runner or (lambda argv: subprocess.run(
            argv, capture_output=True, text=True, timeout=300, shell=False))
        proc = run(["whisper", caminho, "--language", "pt",
                    "--output_format", "txt", "--fp16", "False"])
        texto = (getattr(proc, "stdout", "") or "").strip()
        if getattr(proc, "returncode", 0) == 0 and texto:
            return texto.splitlines()[-1].strip()
        raise VozBlocked("Whisper local falhou/sem texto — "
                         "fallback: digite/dite o comando")
    raise VozBlocked(
        "reconhecimento local não disponível (instale Vosk + modelo pt-BR "
        "local com DEXX_VOSK_MODELO, ou Whisper local); fallback: entrada "
        "de texto/ditado do sistema — nenhuma API paga é exigida")


def gravar_microfone(segundos: float, destino: str,
                     sounddevice_module=None) -> str:
    """Grava do microfone direto (opcional, sounddevice local) p/ WAV.

    Sem a biblioteca/microfone, bloqueia honestamente e o fallback texto
    continua. Nada é enviado para fora da máquina.
    """
    if segundos <= 0 or segundos > 60:
        raise VozBlocked("gravação deve ter entre 1 e 60 segundos")
    if sounddevice_module is None:
        try:
            import sounddevice as sounddevice_module  # opcional local
        except ImportError:
            raise VozBlocked(
                "microfone direto requer sounddevice local opcional; "
                "fallback: digite/dite o comando ou passe --audio arquivo.wav")
    import wave
    taxa = 16000
    audio = sounddevice_module.rec(int(segundos * taxa), samplerate=taxa,
                                   channels=1, dtype="int16")
    sounddevice_module.wait()
    with wave.open(destino, "wb") as wf:
        wf.setnchannels(1); wf.setsampwidth(2); wf.setframerate(taxa)
        wf.writeframes(audio.tobytes())
    return destino

def executar_frase(agent, frase: str, autorizacao, aprovador: str | None,
                   confirmar=False, executar: bool = False, runner=None,
                   falar_fn=None) -> dict:
    """Frase -> plano governado -> confirmação explícita -> execução -> resumo falado.

    confirmar: True, ou callable(plano)->bool chamado com o plano montado.
    Sem confirmação explícita ou sem autorização válida, bloqueia (auditado
    pelo offsec quando a varredura é tentada).
    """
    plano = parse_frase(frase)
    confirmado = confirmar(plano) if callable(confirmar) else bool(confirmar)
    if not confirmado:
        agent.audit.append("voz_blocked", {"frase": plano["frase"],
                           "motivo": "sem confirmação explícita"})
        raise VozBlocked(
            f"plano montado ({plano['perfil']} em {plano['alvo']}), mas sem "
            "confirmação explícita nada executa")
    if autorizacao is None or not (aprovador or "").strip():
        agent.audit.append("voz_blocked", {"frase": plano["frase"],
                           "motivo": "sem autorização/aprovação"})
        raise VozBlocked(
            "voz não substitui autorização escrita, escopo e aprovação "
            "humana registrada — bloqueado")
    agent.audit.append("voz_confirmado", {"frase": plano["frase"],
                       "alvo": plano["alvo"], "perfil": plano["perfil"],
                       "aprovador": aprovador, "executar": executar})
    finding = agent.offsec_scan(plano["perfil"], plano["alvo"], autorizacao,
                                aprovador, executar=executar, runner=runner)
    resumo = resumo_falado([finding])
    voz = (falar_fn or falar)(resumo)
    return {"plano": plano, "finding": finding, "resumo": resumo, "voz": voz}

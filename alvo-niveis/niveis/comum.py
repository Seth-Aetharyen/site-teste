"""Helpers compartilhados pelos niveis de treino.

Tudo aqui e de propósito simples/inseguro onde o treino pede. NAO e codigo de
produção. Cada nivel tem seu proprio banco sqlite em dados/<nivel>.db.
"""

import base64
import hashlib
import hmac
import json
import sqlite3
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
DADOS = BASE / "dados"


def conectar(nome: str) -> sqlite3.Connection:
    """Abre (criando a pasta) o banco sqlite do nivel."""
    DADOS.mkdir(exist_ok=True)
    con = sqlite3.connect(str(DADOS / f"{nome}.db"))
    return con


def pagina(titulo: str, corpo: str) -> str:
    """Molde HTML minimo com noindex."""
    return (
        '<!doctype html><meta name="robots" content="noindex">'
        f"<title>{titulo}</title>{corpo}"
    )


# --------------------------------------------------------------------------
# "WAF" de denylist (usado nos niveis dificil/profissional). Bloqueia formas
# ingenuas; evasao por comentario, codificacao, variacao etc. passa de proposito.
# --------------------------------------------------------------------------
def waf_bloqueia(texto: str, termos):
    """Retorna o primeiro termo (minusculo) encontrado em texto, ou None.

    Comparacao e case-insensitive, entao variar maiuscula/minuscula NAO evade;
    o jeito de evadir e comentario inline, codificacao, tags alternativas etc.
    """
    baixo = (texto or "").lower()
    for t in termos:
        if t in baixo:
            return t
    return None


# --------------------------------------------------------------------------
# JWT HS256 feito na mao (sem dependencia extra). Usado no nivel dificil.
# Implementa de propósito duas falhas opcionais: segredo fraco e aceitar
# alg=none. Quem chama decide se permite none.
# --------------------------------------------------------------------------
def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _b64url_dec(s: str) -> bytes:
    s = s + "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s.encode())


def jwt_emitir(payload: dict, segredo: str) -> str:
    cab = {"alg": "HS256", "typ": "JWT"}
    p1 = _b64url(json.dumps(cab, separators=(",", ":")).encode())
    p2 = _b64url(json.dumps(payload, separators=(",", ":")).encode())
    assin = hmac.new(segredo.encode(), f"{p1}.{p2}".encode(), hashlib.sha256).digest()
    return f"{p1}.{p2}.{_b64url(assin)}"


def jwt_verificar(token: str, segredo: str, permitir_none: bool = False):
    """Valida e devolve o payload, ou None. Se permitir_none, aceita alg=none
    SEM assinatura (falha classica de propósito)."""
    try:
        p1, p2, p3 = token.split(".")
        cab = json.loads(_b64url_dec(p1))
        payload = json.loads(_b64url_dec(p2))
    except Exception:
        return None
    alg = (cab.get("alg") or "").lower()
    if alg == "none":
        return payload if permitir_none else None
    if alg != "hs256":
        return None
    esperado = _b64url(
        hmac.new(segredo.encode(), f"{p1}.{p2}".encode(), hashlib.sha256).digest()
    )
    if hmac.compare_digest(esperado, p3):
        return payload
    return None

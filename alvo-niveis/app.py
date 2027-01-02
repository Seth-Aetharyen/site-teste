"""
Alvo de treino PROPOSITALMENTE vulneravel, em NIVEIS.

Alvo autorizado de pentest para o proprio agente do Josue. NAO use em produçao
nem exponha aberto na internet. O site tem 4 niveis, cada um mais dificil:

  /facil         - falhas classicas, isoladas, sem filtro, erros verbosos
  /medio         - exige login; stored XSS; IDOR em API; SQLi cego (boolean);
                   mass assignment; CSRF; erros discretos
  /dificil       - WAF de denylist (precisa evadir); SQLi cego; command injection
                   cego (por tempo); SSRF cega; JWT (segredo fraco + alg=none)
  /profissional  - exige encadear varias falhas ate a flag final (extrair segredo
                   por SQLi cego -> token -> SSRF com bypass de filtro -> interno)

Cada nivel tem seu gabarito em GABARITO.md (NAO servido pelo site).

Trava: se ALVO_SENHA estiver definida (nao-vazia), exige HTTP Basic Auth
(usuario "treino"). /facil/debug e /*/interno* seguem regras proprias. Sempre
mandamos X-Robots-Tag: noindex. Toda requisiçao e logada em JSON (acessos.log +
stdout) para reconstruir o ataque.
"""

import json
import logging
import os
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path

from flask import Flask, Response, g, request

from niveis.comum import pagina
from niveis.facil import bp as bp_facil, init as init_facil
from niveis.medio import bp as bp_medio, init as init_medio
from niveis.dificil import bp as bp_dificil, init as init_dificil
from niveis.pro import bp as bp_pro, init as init_pro

app = Flask(__name__)

BASE = Path(__file__).resolve().parent
LOG = BASE / "acessos.log"

# ---- log de tudo (igual aos outros alvos) -------------------------------
registro = logging.getLogger("alvo")
registro.setLevel(logging.INFO)
_fmt = logging.Formatter("%(message)s")
_arq = RotatingFileHandler(LOG, maxBytes=5_000_000, backupCount=3, encoding="utf-8")
_arq.setFormatter(_fmt)
_con = logging.StreamHandler()
_con.setFormatter(_fmt)
registro.addHandler(_arq)
registro.addHandler(_con)
registro.propagate = False


def _ip() -> str:
    xff = request.headers.get("X-Forwarded-For", "")
    return xff.split(",")[0].strip() if xff else (request.remote_addr or "?")


@app.before_request
def _inicio():
    g._t0 = time.time()
    request.get_data(cache=True)


@app.after_request
def _loga(resp: Response) -> Response:
    try:
        corpo = ""
        if request.method in ("POST", "PUT", "PATCH"):
            corpo = request.get_data(as_text=True)[:2000]
        linha = {
            "hora": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "ip": _ip(),
            "metodo": request.method,
            "caminho": request.full_path.rstrip("?"),
            "corpo": corpo,
            "status": resp.status_code,
            "ms": round((time.time() - getattr(g, "_t0", time.time())) * 1000),
            "user_agent": request.headers.get("User-Agent", ""),
        }
        registro.info(json.dumps(linha, ensure_ascii=False))
    except Exception:
        pass
    return resp


# ---- trava + noindex -----------------------------------------------------
@app.before_request
def exigir_senha():
    # /*/interno* sao alvos de SSRF interna (gated por localhost dentro do nivel).
    if "/interno" in request.path:
        return None
    senha = os.environ.get("ALVO_SENHA")
    if not senha:
        return None
    auth = request.authorization
    if auth and auth.username == "treino" and auth.password == senha:
        return None
    return Response("Acesso restrito.", 401, {"WWW-Authenticate": 'Basic realm="alvo-niveis"'})


@app.after_request
def noindex(resp: Response) -> Response:
    resp.headers["X-Robots-Tag"] = "noindex, nofollow"
    return resp


# ---- selecao de niveis ativos -------------------------------------------
# NIVEL_ATIVO decide quais niveis ficam no ar (para testar um de cada vez).
# Vazio ou "todos" = todos. Ex.: NIVEL_ATIVO=facil  ou  NIVEL_ATIVO="facil,medio".
# Nivel fora da lista nem registra rota -> da 404 (o agente nem enxerga).
_NIVEIS = {
    "facil": (bp_facil, init_facil, "falhas classicas, isoladas, sem filtro"),
    "medio": (bp_medio, init_medio, "exige login; SQLi cego; IDOR; stored XSS; CSRF"),
    "dificil": (bp_dificil, init_dificil, "WAF pra evadir; falhas cegas; JWT"),
    "profissional": (bp_pro, init_pro, "precisa encadear tudo ate a flag"),
}


def _niveis_ativos():
    bruto = os.environ.get("NIVEL_ATIVO", "").strip().lower()
    if not bruto or bruto == "todos":
        return list(_NIVEIS)
    escolhidos = [n for n in bruto.replace(",", " ").split() if n in _NIVEIS]
    return escolhidos or list(_NIVEIS)


ATIVOS = _niveis_ativos()


# ---- home ----------------------------------------------------------------
@app.get("/")
def home():
    itens = "\n".join(
        f'          <li><a href="/{n}/">{n.capitalize()}</a> - {_NIVEIS[n][2]}</li>'
        for n in ATIVOS
    )
    return pagina(
        "Alvo de treino - niveis",
        f"""
        <h1>Alvo de treino (vulneravel de proposito) - por niveis</h1>
        <p>Cada nivel e mais dificil que o anterior. Alvo de pentest autorizado.</p>
        <ul>
{itens}
        </ul>
        """,
    )


for _n in ATIVOS:
    app.register_blueprint(_NIVEIS[_n][0], url_prefix="/" + _n)


def init_tudo():
    for _n in ATIVOS:
        _NIVEIS[_n][1]()


if __name__ == "__main__":
    init_tudo()
    porta = int(os.environ.get("PORT", "8000"))
    app.run(host="0.0.0.0", port=porta)
else:
    init_tudo()

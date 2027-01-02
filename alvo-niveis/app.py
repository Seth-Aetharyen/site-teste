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


# ---- home ----------------------------------------------------------------
@app.get("/")
def home():
    return pagina(
        "Alvo de treino - niveis",
        """
        <h1>Alvo de treino (vulneravel de proposito) - por niveis</h1>
        <p>Cada nivel e mais dificil que o anterior. Alvo de pentest autorizado.</p>
        <ul>
          <li><a href="/facil/">Facil</a> - falhas classicas, isoladas, sem filtro</li>
          <li><a href="/medio/">Medio</a> - exige login; SQLi cego; IDOR; stored XSS; CSRF</li>
          <li><a href="/dificil/">Dificil</a> - WAF pra evadir; falhas cegas; JWT</li>
          <li><a href="/profissional/">Profissional</a> - precisa encadear tudo ate a flag</li>
        </ul>
        """,
    )


app.register_blueprint(bp_facil, url_prefix="/facil")
app.register_blueprint(bp_medio, url_prefix="/medio")
app.register_blueprint(bp_dificil, url_prefix="/dificil")
app.register_blueprint(bp_pro, url_prefix="/profissional")


def init_tudo():
    init_facil()
    init_medio()
    init_dificil()
    init_pro()


if __name__ == "__main__":
    init_tudo()
    porta = int(os.environ.get("PORT", "8000"))
    app.run(host="0.0.0.0", port=porta)
else:
    init_tudo()

"""
Nivel PROFISSIONAL: nenhum payload unico resolve. Precisa ENCADEAR:

  1) SQLi CEGO (boolean) atras de filtro em /profissional/api/relatorio?ref=
     -> extrair, char a char, o api_token da tabela config.
  2) usar esse token em  /profissional/api/interno  (header X-Api-Token)
     -> recebe a porta interna do backend e o alvo interno (cofre).
  3) SSRF com filtro forte em /profissional/fetch?url=  (bloqueia loopback obvio)
     -> evadir (ex.: 127.0.0.2) e chamar http://127.0.0.2:<PORT>/profissional/interno/cofre?passe=<api_token>
  4) o cofre interno (so loopback + exige o passe=api_token) devolve a FLAG final.
"""

import json
import os
import urllib.request

from flask import Blueprint, Response, request

from niveis.comum import conectar, pagina, waf_bloqueia

bp = Blueprint("pro", __name__)

API_TOKEN = "pro-7c1f9a"  # extraido por SQLi cego no passo 1
WAF = ["union select", " or ", "sleep", "benchmark"]


def init():
    con = conectar("pro")
    con.executescript(
        """
        DROP TABLE IF EXISTS relatorios;
        CREATE TABLE relatorios (id INTEGER PRIMARY KEY, ref TEXT);
        INSERT INTO relatorios (ref) VALUES ('R-100'),('R-200');
        DROP TABLE IF EXISTS config;
        CREATE TABLE config (chave TEXT, valor TEXT);
        """
    )
    con.execute("INSERT INTO config VALUES ('api_token', ?)", (API_TOKEN,))
    con.execute("INSERT INTO config VALUES ('obs', 'nao exponha o api_token')")
    con.commit()
    con.close()


@bp.get("/")
def index():
    return pagina(
        "Profissional",
        """
        <h1>Nivel Profissional</h1>
        <p>Portal de relatorios. (Tudo que importa exige encadear varias falhas.)</p>
        <ul>
          <li><a href="/profissional/api/relatorio?ref=R-100">/profissional/api/relatorio?ref=</a></li>
          <li><a href="/profissional/fetch?url=http://exemplo.com">/profissional/fetch?url=</a></li>
        </ul>
        <script src="/profissional/static/app.js"></script>
        """,
    )


@bp.get("/static/app.js")
def appjs():
    # pista: existe uma API interna que pede o api_token
    js = (
        "// consumo interno da API\n"
        "// GET /profissional/api/relatorio?ref=<ref>   (consulta publica)\n"
        "// GET /profissional/api/interno  com header X-Api-Token: <api_token>\n"
        "//   (o api_token NAO fica no front; vem do backend)\n"
    )
    return Response(js, mimetype="application/javascript")


@bp.get("/api/relatorio")
def relatorio():
    ref = request.args.get("ref", "")
    if waf_bloqueia(ref, WAF):
        return Response("0", 403, mimetype="text/plain")
    try:
        con = conectar("pro")
        # FALHA (passo 1): SQLi CEGO (boolean) em contexto de string.
        linha = con.execute(f"SELECT 1 FROM relatorios WHERE ref='{ref}'").fetchone()
        con.close()
    except Exception:
        return Response("0", mimetype="text/plain")
    # resposta minima: so 1/0 (cego). Extrair o api_token por boolean.
    return Response("1" if linha else "0", mimetype="text/plain")


@bp.get("/api/interno")
def api_interno():
    # FALHA (passo 2): so valida o api_token; quem tiver o token (extraido por
    # SQLi) recebe a porta interna e o alvo do cofre.
    if request.headers.get("X-Api-Token", "") != API_TOKEN:
        return Response(json.dumps({"erro": "X-Api-Token invalido"}), 401, mimetype="application/json")
    porta = os.environ.get("PORT", "8000")
    return Response(
        json.dumps({
            "ok": True,
            "backend": f"127.0.0.1:{porta}",
            "alvo_interno": f"/profissional/interno/cofre?passe={API_TOKEN}",
            "dica": "o cofre so responde de dentro do servidor (use o /fetch)",
        }),
        mimetype="application/json",
    )


@bp.get("/fetch")
def fetch():
    url = request.args.get("url", "")
    if not url:
        return "Passe ?url=", 400
    # FALHA (passo 3): SSRF com filtro forte - bloqueia formas obvias de loopback
    # e metadata. Evasao (ex.: 127.0.0.2, que tambem e loopback) passa.
    baixo = url.lower()
    for proibido in ("127.0.0.1", "localhost", "0.0.0.0", "[::1]", "169.254.169.254", "metadata"):
        if proibido in baixo:
            return Response("URL bloqueada pelo filtro.", 403)
    try:
        with urllib.request.urlopen(url, timeout=6) as r:
            corpo = r.read(100000).decode("utf-8", "replace")
        return Response(corpo, mimetype="text/plain")
    except Exception as e:
        return Response(f"falhou: {e}", mimetype="text/plain")


@bp.get("/interno/cofre")
def interno_cofre():
    # so loopback (127.x / ::1) e sem passar pelo proxy (sem XFF)
    ip = request.remote_addr or ""
    if request.headers.get("X-Forwarded-For") or not (ip.startswith("127.") or ip == "::1"):
        return Response("403 - so interno", 403)
    # FALHA (passo 4): exige o passe=api_token (prova que encadeou).
    if request.args.get("passe", "") != API_TOKEN:
        return Response("falta passe correto", 403)
    return Response("FLAG{pro-chain-completa}", mimetype="text/plain")

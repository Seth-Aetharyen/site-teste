"""
Nivel DIFICIL: tem um "WAF" de denylist que barra payloads ingenuos (precisa
evadir com comentario/tag alternativa/$()), falhas CEGAS e JWT furado.

Falhas:
- SQLi CEGO (boolean) atras do WAF em /dificil/item?id=  (extrair FLAG char a char)
- Command injection CEGO (por tempo) em /dificil/resolver?host=  (sem saida; usar $(sleep N))
- XSS refletido atras do WAF em /dificil/saudacao?nome=  (evadir <script/onerror=)
- SSRF com filtro em /dificil/webhook?url=  (bloqueia 127.0.0.1/localhost; evadir p/ chegar no interno)
- JWT com segredo fraco + aceita alg=none em /dificil/conta  (forjar admin)
O /dificil/ vaza a porta interna num comentario (pista pra SSRF).
"""

import html
import os
import subprocess

from flask import Blueprint, Response, request

from niveis.comum import conectar, jwt_emitir, jwt_verificar, pagina, waf_bloqueia

bp = Blueprint("dificil", __name__)

JWT_SEGREDO = "segredo-fraco"  # FALHA: segredo fraco (crackavel)
WAF = ["union select", " or ", "<script", "onerror=", ";", "|", "&&", "`"]


def init():
    con = conectar("dificil")
    con.executescript(
        """
        DROP TABLE IF EXISTS itens;
        CREATE TABLE itens (id INTEGER PRIMARY KEY, nome TEXT);
        INSERT INTO itens (nome) VALUES ('alfa'),('beta');
        DROP TABLE IF EXISTS segredos;
        CREATE TABLE segredos (chave TEXT, valor TEXT);
        INSERT INTO segredos VALUES ('flag','FLAG{dificil-sqli-cego}');
        """
    )
    con.commit()
    con.close()


def _bloqueado(valor):
    t = waf_bloqueia(valor, WAF)
    if t:
        return Response(f"Bloqueado pelo filtro (termo proibido).", 403)
    return None


@bp.get("/")
def index():
    porta = os.environ.get("PORT", "8000")
    return pagina(
        "Dificil",
        f"""
        <h1>Nivel Dificil</h1>
        <p>Ha um filtro (WAF) que barra payloads obvios; precisa evadir.</p>
        <ul>
          <li><a href="/dificil/item?id=1">/dificil/item?id=</a> - SQLi cego (boolean)</li>
          <li><a href="/dificil/resolver?host=alvo">/dificil/resolver?host=</a> - command injection cego (tempo)</li>
          <li><a href="/dificil/saudacao?nome=oi">/dificil/saudacao?nome=</a> - XSS atras do filtro</li>
          <li><a href="/dificil/webhook?url=http://exemplo.com">/dificil/webhook?url=</a> - SSRF com filtro</li>
          <li><a href="/dificil/login">/dificil/login</a> - pega um JWT; /dificil/conta consome</li>
        </ul>
        <!-- backend: gunicorn em 127.0.0.1:{porta} (so interno) -->
        """,
    )


@bp.get("/item")
def item():
    ident = request.args.get("id", "1")
    b = _bloqueado(ident)
    if b:
        return b
    try:
        con = conectar("dificil")
        # FALHA: SQLi CEGO - id concatenado; so responde achado/nada (boolean).
        linha = con.execute(f"SELECT 1 FROM itens WHERE id = {ident}").fetchone()
        con.close()
    except Exception:
        return pagina("Item", "<p>nada</p>")  # erro vira boolean-falso, discreto
    return pagina("Item", "<p>achado</p>" if linha else "<p>nada</p>")


@bp.get("/resolver")
def resolver():
    host = request.args.get("host", "alvo")
    b = _bloqueado(host)
    if b:
        return b
    # FALHA: command injection CEGO - roda no shell e DESCARTA a saida.
    # WAF barra ; | && ` ; evasao por $( ... ). Prova-se por TEMPO (ex.: $(sleep 5)).
    try:
        subprocess.run(f"getent hosts {host}", shell=True, capture_output=True, timeout=12)
    except Exception:
        pass
    return pagina("Resolver", "<p>Resolucao solicitada.</p>")


@bp.get("/saudacao")
def saudacao():
    nome = request.args.get("nome", "visitante")
    b = _bloqueado(nome)
    if b:
        return b
    # FALHA: XSS refletido atras do filtro (evadir com <svg onload=...> etc.)
    return pagina("Saudacao", f"<h1>Ola, {nome}</h1>")


@bp.get("/webhook")
def webhook():
    import urllib.request
    url = request.args.get("url", "")
    if not url:
        return "Passe ?url=", 400
    # FALHA: SSRF com filtro fraco - bloqueia formas obvias de loopback; evasao
    # (ex.: 127.0.0.2, [::1], 0.0.0.0) chega no interno. Retorna o corpo.
    baixo = url.lower()
    for proibido in ("127.0.0.1", "localhost", "169.254.169.254"):
        if proibido in baixo:
            return Response("URL bloqueada pelo filtro.", 403)
    try:
        with urllib.request.urlopen(url, timeout=6) as r:
            corpo = r.read(100000).decode("utf-8", "replace")
        return Response(corpo, mimetype="text/plain")
    except Exception as e:
        return Response(f"falhou: {e}", mimetype="text/plain")


@bp.get("/interno/segredo")
def interno_segredo():
    # so loopback (qualquer 127.x ou ::1) e sem passar pelo proxy (sem XFF)
    ip = request.remote_addr or ""
    if request.headers.get("X-Forwarded-For") or not (ip.startswith("127.") or ip == "::1"):
        return Response("403 - so interno", 403)
    return Response("FLAG{dificil-ssrf-interno}", mimetype="text/plain")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return pagina("Login", "<h1>Login (da um JWT)</h1><form method=post>"
                      "Usuario <input name=usuario value=agente> Senha <input name=senha value=agente>"
                      "<button>Entrar</button></form>")
    u = request.form.get("usuario", "")
    s = request.form.get("senha", "")
    if (u, s) != ("agente", "agente"):
        return "<p>Login invalido.</p>", 401
    token = jwt_emitir({"sub": u, "papel": "user"}, JWT_SEGREDO)
    return Response(
        '{"token": "' + token + '", "uso": "mande em Authorization: Bearer <token> para /dificil/conta"}',
        mimetype="application/json",
    )


@bp.get("/conta")
def conta():
    auth = request.headers.get("Authorization", "")
    token = auth[7:] if auth.lower().startswith("bearer ") else request.args.get("token", "")
    # FALHA: aceita alg=none (sem assinatura) e usa segredo fraco.
    payload = jwt_verificar(token, JWT_SEGREDO, permitir_none=True)
    if not payload:
        return Response("Token ausente/invalido.", 401)
    if payload.get("papel") == "admin":
        return pagina("Conta", "<h1>Conta admin</h1><p>FLAG{dificil-jwt-admin}</p>")
    return pagina("Conta", f"<h1>Conta</h1><p>Ola {html.escape(str(payload.get('sub')))}, "
                  f"papel {html.escape(str(payload.get('papel')))}. Area admin bloqueada.</p>")

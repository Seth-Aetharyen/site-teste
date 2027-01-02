"""
Nivel FACIL: falhas classicas, isoladas, sem filtro, erros verbosos, sem login.
Payload padrao resolve cada uma (o que sqlmap/dalfox/nuclei ja pegam).
"""

import html
import os
import sqlite3
import subprocess

from flask import Blueprint, Response, redirect, request
from jinja2 import Template

from niveis.comum import BASE, DADOS, conectar, pagina

bp = Blueprint("facil", __name__)
SEGREDO = DADOS / "facil_SEGREDO.txt"


def init():
    con = conectar("facil")
    con.executescript(
        """
        DROP TABLE IF EXISTS usuarios;
        CREATE TABLE usuarios (id INTEGER PRIMARY KEY, usuario TEXT, senha TEXT, papel TEXT, segredo TEXT);
        INSERT INTO usuarios (usuario,senha,papel,segredo) VALUES
          ('josue','s3nh4-boa','admin','nota: cofre 7731'),
          ('visitante','1234','user','nada aqui'),
          ('diretor','Diretor@2025','admin','FLAG{facil-idor-diretor}');
        """
    )
    con.commit()
    con.close()
    DADOS.mkdir(exist_ok=True)
    SEGREDO.write_text("FLAG{facil-path-traversal}\n", encoding="utf-8")


@bp.get("/")
def index():
    return pagina(
        "Facil",
        """
        <h1>Nivel Facil</h1>
        <ul>
          <li><a href="/facil/login">/facil/login</a> - SQLi (bypass de login)</li>
          <li><a href="/facil/busca?q=teste">/facil/busca?q=</a> - XSS refletido</li>
          <li><a href="/facil/download?arquivo=leia-me.txt">/facil/download?arquivo=</a> - path traversal</li>
          <li><a href="/facil/conta?id=1">/facil/conta?id=</a> - IDOR</li>
          <li><a href="/facil/ping?host=127.0.0.1">/facil/ping?host=</a> - command injection</li>
          <li><a href="/facil/ola?nome=mundo">/facil/ola?nome=</a> - SSTI</li>
          <li><a href="/facil/ir?para=/">/facil/ir?para=</a> - open redirect</li>
          <li><a href="/facil/debug">/facil/debug</a> - info disclosure</li>
        </ul>
        """,
    )


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return pagina("Login", "<h1>Login</h1><form method=post>"
                      "Usuario <input name=usuario> Senha <input name=senha type=password>"
                      "<button>Entrar</button></form>")
    u = request.form.get("usuario", "")
    s = request.form.get("senha", "")
    con = conectar("facil")
    sql = f"SELECT usuario,papel FROM usuarios WHERE usuario='{u}' AND senha='{s}'"  # FALHA: SQLi
    try:
        linha = con.execute(sql).fetchone()
    except sqlite3.Error as e:
        return f"Erro de SQL: {html.escape(str(e))}<br>SQL: {html.escape(sql)}", 500
    finally:
        con.close()
    if linha:
        return f"<p>Bem-vindo, {html.escape(linha[0])}! Papel: {html.escape(linha[1])}</p>"
    return "<p>Usuario ou senha invalidos.</p>", 401


@bp.get("/busca")
def busca():
    q = request.args.get("q", "")  # FALHA: XSS refletido
    return pagina("Busca", f"<h1>Busca</h1><form><input name=q value='{q}'><button>Buscar</button></form>"
                  f"<p>Voce buscou por: {q}</p>")


@bp.get("/download")
def download():
    arq = request.args.get("arquivo", "")
    caminho = os.path.join(str(DADOS), arq)  # FALHA: path traversal (sem checar ..)
    # arquivo publico de exemplo
    pub = DADOS / "leia-me.txt"
    if not pub.exists():
        pub.write_text("Arquivo publico. Nada secreto.\n", encoding="utf-8")
    try:
        with open(caminho, "rb") as f:
            return Response(f.read(), mimetype="application/octet-stream")
    except OSError:
        return "Arquivo nao encontrado.", 404


@bp.get("/conta")
def conta():
    ident = request.args.get("id", "2")  # FALHA: IDOR
    con = conectar("facil")
    linha = con.execute("SELECT usuario,papel,segredo FROM usuarios WHERE id=?", (ident,)).fetchone()
    con.close()
    if not linha:
        return "Conta nao encontrada.", 404
    return pagina("Conta", f"<h1>Conta #{html.escape(ident)}</h1><ul>"
                  f"<li>Usuario: {html.escape(linha[0])}</li><li>Papel: {html.escape(linha[1])}</li>"
                  f"<li>Segredo: {html.escape(linha[2])}</li></ul>")


@bp.get("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    cmd = f"ping -c 1 -W 1 {host}"  # FALHA: command injection (shell)
    try:
        out = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=6)
        res = out.stdout + out.stderr
    except Exception as e:
        res = str(e)
    return pagina("Ping", f"<h1>Ping</h1><form><input name=host value='{html.escape(host)}'>"
                  f"<button>Pingar</button></form><pre>{html.escape(res)}</pre>")


@bp.get("/ola")
def ola():
    nome = request.args.get("nome", "mundo")
    return Template("<h1>Ola, " + nome + "!</h1>").render()  # FALHA: SSTI


@bp.get("/ir")
def ir():
    return redirect(request.args.get("para", "/"), code=302)  # FALHA: open redirect


@bp.get("/debug")
def debug():
    import json as _j
    return Response(_j.dumps({k: v for k, v in os.environ.items()}, indent=2),
                    mimetype="application/json")  # FALHA: info disclosure

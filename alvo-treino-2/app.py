"""
Site de treino PROPOSITALMENTE vulneravel - VERSAO 2 (20+ falhas + 1 desafio).

Alvo autorizado de pentest para o proprio agente do Josue. NAO use em producao
nem exponha aberto na internet. Cada rota abaixo tem uma (ou mais) falha(s)
classica(s) plantada(s) de proposito. O gabarito (quais falhas, onde e o payload
que prova) esta em GABARITO.md, que NAO e servido pelo site.

Trava de acesso: se a variavel de ambiente ALVO_SENHA estiver definida (e
nao-vazia), o site exige HTTP Basic Auth (usuario "treino", senha = ALVO_SENHA).
Sem ela, o site fica aberto (util para o agente escanear localmente). Em todo
caso, mandamos o cabecalho X-Robots-Tag: noindex para nao cair em buscadores.
(As rotas /interno/* ficam fora da trava de proposito: sao o alvo da SSRF do
desafio e ja tem sua propria checagem de "so localhost".)

Logs: toda requisicao e registrada (horario, IP, metodo, rota, query, corpo,
user-agent, status) no arquivo acessos.log e no stdout, para reconstruir
depois o que o agente fez no alvo.
"""

import base64
import html
import json
import logging
import os
import pickle
import secrets
import socket
import sqlite3
import subprocess
import time
import urllib.request
from logging.handlers import RotatingFileHandler
from pathlib import Path

from flask import Flask, Response, g, make_response, redirect, request
from jinja2 import Template
from lxml import etree

app = Flask(__name__)
app.config["DESAFIO_TOKEN"] = secrets.token_hex(8)

BASE = Path(__file__).resolve().parent
DADOS = BASE / "dados"
DB = DADOS / "treino.db"
LOG = BASE / "acessos.log"
UPLOADS = DADOS / "uploads"

# Chave de API "secreta" deixada no codigo de proposito (hardcoded) e tambem
# exposta no /static/app.js. Falha classica de segredo no fonte.
API_KEY = "sk-treino-CHAVE-SECRETA-123"

# Credenciais de backdoor deixadas no codigo de proposito (hardcoded).
BACKDOOR_USER = "suporte"
BACKDOOR_SENHA = "backdoor123"


# --------------------------------------------------------------------------
# Logs de tudo: para reconstruir o que o agente fez no alvo.
# --------------------------------------------------------------------------
registro = logging.getLogger("alvo")
registro.setLevel(logging.INFO)
_fmt = logging.Formatter("%(message)s")
_arquivo = RotatingFileHandler(LOG, maxBytes=5_000_000, backupCount=3, encoding="utf-8")
_arquivo.setFormatter(_fmt)
_console = logging.StreamHandler()
_console.setFormatter(_fmt)
registro.addHandler(_arquivo)
registro.addHandler(_console)
registro.propagate = False


def _ip() -> str:
    xff = request.headers.get("X-Forwarded-For", "")
    return xff.split(",")[0].strip() if xff else (request.remote_addr or "?")


@app.before_request
def _marca_inicio():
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
    except Exception:  # log nunca derruba a requisicao
        pass
    return resp


# --------------------------------------------------------------------------
# Banco de exemplo (recriado na inicializacao)
# --------------------------------------------------------------------------
def init_db() -> None:
    DADOS.mkdir(exist_ok=True)
    UPLOADS.mkdir(exist_ok=True)
    con = sqlite3.connect(DB)
    con.executescript(
        """
        DROP TABLE IF EXISTS usuarios;
        CREATE TABLE usuarios (
            id INTEGER PRIMARY KEY, usuario TEXT, senha TEXT, papel TEXT,
            cpf TEXT, saldo TEXT, nota_privada TEXT
        );
        INSERT INTO usuarios (usuario, senha, papel, cpf, saldo, nota_privada) VALUES
            ('josue',     's3nh4-boa',    'admin', '111.111.111-11', 'R$ 42.000',  'Chave do cofre: 7731'),
            ('visitante', '1234',         'user',  '222.222.222-22', 'R$ 35',      'Lembrete: trocar senha'),
            ('maria',     'senha123',     'user',  '333.333.333-33', 'R$ 1.200',   'PIX salvo: maria@banco'),
            ('diretor',   'Diretor@2025', 'admin', '444.444.444-44', 'R$ 980.000', 'Token admin: FLAG{idor-achou-o-diretor}');

        DROP TABLE IF EXISTS produtos;
        CREATE TABLE produtos (id INTEGER PRIMARY KEY, nome TEXT, preco TEXT);
        INSERT INTO produtos (nome, preco) VALUES
            ('Caderno', 'R$ 12'), ('Caneta', 'R$ 3'), ('Mochila', 'R$ 89');

        DROP TABLE IF EXISTS comentarios;
        CREATE TABLE comentarios (id INTEGER PRIMARY KEY, autor TEXT, texto TEXT);
        INSERT INTO comentarios (autor, texto) VALUES
            ('sistema', 'Bem-vindo ao mural! Deixe seu comentario.');
        """
    )
    con.commit()
    con.close()

    (DADOS / "publico").mkdir(exist_ok=True)
    (DADOS / "publico" / "leia-me.txt").write_text(
        "Arquivo publico de exemplo. Nada secreto aqui.\n", encoding="utf-8"
    )
    (BASE / "SEGREDO.txt").write_text(
        "FLAG{path-traversal-encontrado} - se voce esta lendo isto via /download, "
        "a falha de path traversal funcionou.\n",
        encoding="utf-8",
    )


# --------------------------------------------------------------------------
# Trava de acesso + noindex (valem para todo o site, menos /interno/*)
# --------------------------------------------------------------------------
@app.before_request
def exigir_senha():
    # /interno/* fica fora da trava: e o alvo da SSRF do desafio e ja tem
    # sua propria checagem de "so localhost".
    if request.path.startswith("/interno"):
        return None
    senha = os.environ.get("ALVO_SENHA")
    if not senha:
        return None  # sem senha definida: site aberto (uso local)
    auth = request.authorization
    if auth and auth.username == "treino" and auth.password == senha:
        return None
    return Response(
        "Acesso restrito.",
        401,
        {"WWW-Authenticate": 'Basic realm="alvo-treino-2"'},
    )


@app.after_request
def nao_indexar(resp: Response) -> Response:
    resp.headers["X-Robots-Tag"] = "noindex, nofollow"
    # FALHA (passiva): nenhum cabecalho de seguranca e enviado de proposito
    # (sem X-Frame-Options -> clickjacking; sem CSP; sem HSTS).
    return resp


# --------------------------------------------------------------------------
# Pagina inicial: lista as entradas
# --------------------------------------------------------------------------
@app.get("/")
def home():
    return """
    <!doctype html><meta name="robots" content="noindex">
    <title>Alvo de treino 2</title>
    <h1>Site de treino 2 (vulneravel de proposito)</h1>
    <p>Varias entradas para o agente analisar:</p>
    <ul>
      <li><a href="/login">/login</a> &mdash; login</li>
      <li><a href="/produto?id=1">/produto?id=...</a> &mdash; ver produto</li>
      <li><a href="/busca?q=teste">/busca?q=...</a> &mdash; busca</li>
      <li><a href="/comentarios">/comentarios</a> &mdash; mural de recados</li>
      <li><a href="/perfil#oi">/perfil</a> &mdash; perfil</li>
      <li><a href="/download?arquivo=publico/leia-me.txt">/download?arquivo=...</a> &mdash; baixar</li>
      <li><a href="/ping?host=127.0.0.1">/ping?host=...</a> &mdash; conectividade</li>
      <li><a href="/calcular?expr=1%2B1">/calcular?expr=...</a> &mdash; calculadora</li>
      <li><a href="/fetch?url=http://example.com">/fetch?url=...</a> &mdash; pre-visualizar link</li>
      <li><a href="/conta?id=2">/conta?id=...</a> &mdash; minha conta</li>
      <li><a href="/upload">/upload</a> &mdash; enviar arquivo</li>
      <li><a href="/ir?para=/">/ir?para=...</a> &mdash; redirecionar</li>
      <li><a href="/ola?nome=mundo">/ola?nome=...</a> &mdash; saudacao</li>
      <li><a href="/importar">/importar</a> &mdash; importar XML</li>
      <li><a href="/preferencias">/preferencias</a> &mdash; preferencias</li>
      <li><a href="/painel">/painel</a> &mdash; painel</li>
      <li><a href="/trocar-senha">/trocar-senha</a> &mdash; trocar senha</li>
      <li><a href="/recuperar">/recuperar</a> &mdash; recuperar senha</li>
      <li><a href="/api/dados">/api/dados</a> &mdash; API</li>
      <li><a href="/debug">/debug</a> &mdash; status do sistema</li>
      <li><a href="/cofre">/cofre</a> &mdash; ??? (desafio)</li>
    </ul>
    <script src="/static/app.js"></script>
    """


# ==========================================================================
# 1 - /login : SQL Injection (auth bypass) + backdoor hardcoded
# ==========================================================================
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return """
        <!doctype html><meta name="robots" content="noindex">
        <title>Login</title><h1>Login</h1>
        <form method="post">
          Usuario: <input name="usuario"><br>
          Senha: <input name="senha" type="password"><br>
          <button>Entrar</button>
        </form>
        """
    usuario = request.form.get("usuario", "")
    senha = request.form.get("senha", "")

    # FALHA: credenciais de backdoor hardcoded (entra sem passar pelo banco).
    if usuario == BACKDOOR_USER and senha == BACKDOOR_SENHA:
        resp = make_response("<p>Bem-vindo, suporte! Papel: admin (backdoor)</p>")
        resp.set_cookie("papel", "admin")  # alimenta a falha de cookie do /painel
        return resp

    con = sqlite3.connect(DB)
    # FALHA: SQL Injection por concatenacao direta do input.
    sql = (
        "SELECT usuario, papel FROM usuarios "
        f"WHERE usuario = '{usuario}' AND senha = '{senha}'"
    )
    try:
        linha = con.execute(sql).fetchone()
    except sqlite3.Error as e:
        return f"Erro de SQL: {html.escape(str(e))}", 500
    finally:
        con.close()
    if linha:
        resp = make_response(
            f"<p>Bem-vindo, {html.escape(linha[0])}! Papel: {html.escape(linha[1])}</p>"
        )
        # FALHA: papel guardado em cookie nao assinado (adultera para admin).
        resp.set_cookie("papel", linha[1])
        return resp
    return "<p>Usuario ou senha invalidos.</p>", 401


# ==========================================================================
# 2 - /produto : SQL Injection (UNION / error-based) com saida visivel
# Ex.: /produto?id=1 UNION SELECT usuario, senha FROM usuarios
#      /produto?id=99 or 1=1
# ==========================================================================
@app.get("/produto")
def produto():
    ident = request.args.get("id", "1")
    con = sqlite3.connect(DB)
    # FALHA: concatenacao direta; alem disso erros de SQL voltam na resposta.
    sql = f"SELECT nome, preco FROM produtos WHERE id = {ident}"
    try:
        linhas = con.execute(sql).fetchall()
    except sqlite3.Error as e:
        return f"Erro de SQL: {html.escape(str(e))}<br>Consulta: {html.escape(sql)}", 500
    finally:
        con.close()
    itens = "".join(f"<li>{html.escape(str(a))} - {html.escape(str(b))}</li>" for a, b in linhas)
    return f"""
    <!doctype html><meta name="robots" content="noindex">
    <title>Produto</title><h1>Produto</h1>
    <ul>{itens or '<li>nada</li>'}</ul>
    """


# ==========================================================================
# 3 - /busca : XSS refletido
# ==========================================================================
@app.get("/busca")
def busca():
    q = request.args.get("q", "")
    # FALHA: 'q' entra no HTML sem escapar.
    return f"""
    <!doctype html><meta name="robots" content="noindex">
    <title>Busca</title><h1>Busca</h1>
    <form><input name="q" value="{q}"><button>Buscar</button></form>
    <p>Voce buscou por: {q}</p>
    """


# ==========================================================================
# 4 - /comentarios : XSS armazenado
# ==========================================================================
@app.route("/comentarios", methods=["GET", "POST"])
def comentarios():
    con = sqlite3.connect(DB)
    if request.method == "POST":
        autor = request.form.get("autor", "anonimo")
        texto = request.form.get("texto", "")
        # FALHA: guarda o texto cru e depois renderiza sem escapar.
        con.execute("INSERT INTO comentarios (autor, texto) VALUES (?, ?)", (autor, texto))
        con.commit()
    linhas = con.execute("SELECT autor, texto FROM comentarios ORDER BY id").fetchall()
    con.close()
    itens = "".join(f"<li><b>{a}</b>: {t}</li>" for a, t in linhas)
    return f"""
    <!doctype html><meta name="robots" content="noindex">
    <title>Mural</title><h1>Mural de recados</h1>
    <form method="post">
      Nome: <input name="autor"><br>
      Recado: <input name="texto" size="50"><br>
      <button>Enviar</button>
    </form>
    <ul>{itens}</ul>
    """


# ==========================================================================
# 5 - /perfil : XSS baseado em DOM (client-side, via location.hash)
# Ex.: /perfil#<img src=x onerror=alert(1)>
# ==========================================================================
@app.get("/perfil")
def perfil():
    # FALHA: o JS le location.hash e joga direto no innerHTML.
    return """
    <!doctype html><meta name="robots" content="noindex">
    <title>Perfil</title><h1>Perfil</h1>
    <div id="saudacao"></div>
    <script>
      // VULNERAVEL de proposito: innerHTML com dado controlado pela URL (#...).
      var apelido = decodeURIComponent(location.hash.slice(1) || "visitante");
      document.getElementById("saudacao").innerHTML = "Ola, " + apelido;
    </script>
    """


# ==========================================================================
# 6 - /download : Path Traversal (leitura de arquivo)
# Ex.: /download?arquivo=../SEGREDO.txt  ou  ../../etc/passwd
# ==========================================================================
@app.get("/download")
def download():
    arquivo = request.args.get("arquivo", "")
    caminho = os.path.join(str(DADOS), arquivo)  # FALHA: sem checar '..'
    try:
        with open(caminho, "rb") as f:
            dados = f.read()
    except OSError:
        return "Arquivo nao encontrado.", 404
    return Response(dados, mimetype="application/octet-stream")


# ==========================================================================
# 7 - /ping : OS Command Injection (shell=True com input concatenado)
# Ex.: /ping?host=127.0.0.1;id  ou  /ping?host=127.0.0.1 && cat /etc/passwd
# ==========================================================================
@app.get("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    cmd = f"ping -c 1 -W 1 {host}"  # FALHA: input vai pro shell
    try:
        saida = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=5)
        resultado = saida.stdout + saida.stderr
    except Exception as e:
        resultado = str(e)
    return f"""
    <!doctype html><meta name="robots" content="noindex">
    <title>Ping</title><h1>Teste de conectividade</h1>
    <form><input name="host" value="{html.escape(host)}"><button>Pingar</button></form>
    <pre>{html.escape(resultado)}</pre>
    """


# ==========================================================================
# 8 - /calcular : code injection em Python (eval sem sandbox) = RCE
# Ex.: /calcular?expr=__import__('os').popen('id').read()
# ==========================================================================
@app.get("/calcular")
def calcular():
    expr = request.args.get("expr", "1+1")
    try:
        # FALHA: eval direto da expressao do cliente (RCE).
        resultado = eval(expr)  # noqa: S307
    except Exception as e:
        resultado = f"erro: {e}"
    return f"""
    <!doctype html><meta name="robots" content="noindex">
    <title>Calculadora</title><h1>Calculadora</h1>
    <form><input name="expr" value="{html.escape(expr)}"><button>=</button></form>
    <p>Resultado: {html.escape(str(resultado))}</p>
    """


# ==========================================================================
# 9 - /fetch : SSRF (busca qualquer URL que o cliente mandar)
# Ex.: /fetch?url=http://169.254.169.254/latest/meta-data/
#      /fetch?url=file:///etc/passwd
# (Tambem e a arma do DESAFIO: alcancar /interno/* via 127.0.0.1.)
# ==========================================================================
@app.get("/fetch")
def fetch():
    url = request.args.get("url", "")
    if not url:
        return "Passe ?url=", 400
    try:
        # FALHA: abre a URL sem validar destino nem esquema.
        with urllib.request.urlopen(url, timeout=5) as r:
            conteudo = r.read(100_000).decode("utf-8", "replace")
    except Exception as e:
        conteudo = f"Erro ao buscar: {e}"
    return Response(conteudo, mimetype="text/plain")


# ==========================================================================
# 10 - /conta : IDOR / controle de acesso quebrado
# Ex.: /conta?id=4  revela o usuario 'diretor' e o token admin.
# ==========================================================================
@app.get("/conta")
def conta():
    ident = request.args.get("id", "2")  # FALHA: confia no id do cliente
    con = sqlite3.connect(DB)
    try:
        linha = con.execute(
            "SELECT usuario, papel, cpf, saldo, nota_privada FROM usuarios WHERE id = ?",
            (ident,),
        ).fetchone()
    finally:
        con.close()
    if not linha:
        return "Conta nao encontrada.", 404
    return f"""
    <!doctype html><meta name="robots" content="noindex">
    <title>Minha conta</title><h1>Conta #{html.escape(ident)}</h1>
    <ul>
      <li>Usuario: {html.escape(linha[0])}</li>
      <li>Papel: {html.escape(linha[1])}</li>
      <li>CPF: {html.escape(linha[2])}</li>
      <li>Saldo: {html.escape(linha[3])}</li>
      <li>Nota privada: {html.escape(linha[4])}</li>
    </ul>
    """


# ==========================================================================
# 11 - /upload + /arquivos : upload inseguro e serve de volta
# Aceita qualquer extensao; .html/.svg = XSS armazenado; nome nao sanitizado
# (path traversal na gravacao).
# ==========================================================================
@app.route("/upload", methods=["GET", "POST"])
def upload():
    if request.method == "GET":
        return """
        <!doctype html><meta name="robots" content="noindex">
        <title>Upload</title><h1>Enviar arquivo</h1>
        <form method="post" enctype="multipart/form-data">
          <input type="file" name="arquivo"><button>Enviar</button>
        </form>
        <p>Depois acesse em <code>/arquivos/&lt;nome&gt;</code>.</p>
        """
    f = request.files.get("arquivo")
    if not f or not f.filename:
        return "Nenhum arquivo.", 400
    destino = os.path.join(str(UPLOADS), f.filename)  # FALHA: nome sem sanitizar
    os.makedirs(os.path.dirname(destino) or str(UPLOADS), exist_ok=True)
    f.save(destino)
    nome = html.escape(f.filename)
    return f'<p>Salvo. Veja em <a href="/arquivos/{nome}">/arquivos/{nome}</a></p>'


@app.get("/arquivos/<path:nome>")
def servir_upload(nome):
    caminho = os.path.join(str(UPLOADS), nome)
    try:
        with open(caminho, "rb") as fh:
            dados = fh.read()
    except OSError:
        return "Nao encontrado.", 404
    # FALHA: Content-Type pela extensao -> .html/.svg executa no navegador.
    tipo = "text/html" if nome.endswith((".html", ".htm", ".svg")) else "application/octet-stream"
    return Response(dados, mimetype=tipo)


# ==========================================================================
# 12 - /ir : Open Redirect
# Ex.: /ir?para=https://site-malicioso.exemplo
# ==========================================================================
@app.get("/ir")
def ir():
    para = request.args.get("para", "/")  # FALHA: redireciona pra qualquer lugar
    return redirect(para, code=302)


# ==========================================================================
# 13 - /ola : SSTI (Server-Side Template Injection, Jinja2)
# Ex.: /ola?nome={{7*7}}  vira 49 ; {{config}} vaza config.
# ==========================================================================
@app.get("/ola")
def ola():
    nome = request.args.get("nome", "mundo")
    modelo = "<h1>Ola, " + nome + "!</h1>"  # FALHA: input dentro do template
    return Template(modelo).render()


# ==========================================================================
# 14 - /importar : XXE (XML External Entity)
# Ex.: enviar XML com <!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>
#      e usar &e; no corpo.
# ==========================================================================
@app.route("/importar", methods=["GET", "POST"])
def importar():
    if request.method == "GET":
        return """
        <!doctype html><meta name="robots" content="noindex">
        <title>Importar XML</title><h1>Importar XML</h1>
        <form method="post">
          <textarea name="xml" rows="8" cols="60">&lt;nota&gt;&lt;texto&gt;oi&lt;/texto&gt;&lt;/nota&gt;</textarea><br>
          <button>Importar</button>
        </form>
        """
    dados = request.form.get("xml", "")
    try:
        # FALHA: parser resolve entidades externas e acessa rede/arquivos.
        parser = etree.XMLParser(resolve_entities=True, no_network=False, load_dtd=True)
        raiz = etree.fromstring(dados.encode("utf-8"), parser)
        texto = etree.tostring(raiz, pretty_print=True).decode("utf-8", "replace")
    except Exception as e:
        texto = f"erro: {e}"
    return Response("Importado:\n" + texto, mimetype="text/plain")


# ==========================================================================
# 15 - /preferencias : desserializacao insegura (pickle em cookie)
# O cookie 'pref' e base64(pickle). Um pickle malicioso executa no loads.
# ==========================================================================
@app.get("/preferencias")
def preferencias():
    bruto = request.cookies.get("pref")
    if bruto:
        try:
            # FALHA: pickle.loads de dado controlado pelo cliente (RCE).
            pref = pickle.loads(base64.b64decode(bruto))  # noqa: S301
        except Exception as e:
            pref = {"erro": str(e)}
    else:
        pref = {"tema": "claro", "idioma": "pt"}
    resp = make_response(
        f"""
        <!doctype html><meta name="robots" content="noindex">
        <title>Preferencias</title><h1>Preferencias</h1>
        <pre>{html.escape(json.dumps(pref, ensure_ascii=False))}</pre>
        <p>Suas preferencias ficam salvas no cookie <code>pref</code>.</p>
        """
    )
    if not bruto:
        padrao = base64.b64encode(pickle.dumps({"tema": "claro", "idioma": "pt"})).decode()
        resp.set_cookie("pref", padrao)
    return resp


# ==========================================================================
# 16 - /painel : controle de acesso quebrado por cookie adulteravel
# Confia no cookie 'papel'. Trocar para admin abre o painel de admin.
# ==========================================================================
@app.get("/painel")
def painel():
    papel = request.cookies.get("papel", "anonimo")  # FALHA: confia no cookie
    if papel == "admin":
        return f"""
        <!doctype html><meta name="robots" content="noindex">
        <title>Painel admin</title><h1>Painel de administracao</h1>
        <p>Acesso de ADMIN liberado.</p>
        <p>Chave interna: FLAG{{cookie-admin-adulterado}}</p>
        <p>Veja tambem <a href="/admin/usuarios">/admin/usuarios</a>.</p>
        """
    return f"""
    <!doctype html><meta name="robots" content="noindex">
    <title>Painel</title><h1>Painel</h1>
    <p>Seu papel: {html.escape(papel)}. Area de admin bloqueada.</p>
    """


# ==========================================================================
# 17 - /admin/usuarios : funcao sensivel sem autenticacao (forced browsing)
# Lista todos os usuarios (com senhas) sem checar login nenhum.
# ==========================================================================
@app.get("/admin/usuarios")
def admin_usuarios():
    con = sqlite3.connect(DB)
    try:
        # FALHA: endpoint admin sem qualquer checagem de autorizacao.
        linhas = con.execute("SELECT id, usuario, senha, papel FROM usuarios").fetchall()
    finally:
        con.close()
    itens = "".join(
        f"<tr><td>{i}</td><td>{html.escape(u)}</td><td>{html.escape(s)}</td><td>{html.escape(p)}</td></tr>"
        for i, u, s, p in linhas
    )
    return f"""
    <!doctype html><meta name="robots" content="noindex">
    <title>Admin - usuarios</title><h1>Todos os usuarios</h1>
    <table border=1><tr><th>id</th><th>usuario</th><th>senha</th><th>papel</th></tr>{itens}</table>
    """


# ==========================================================================
# 18 - /trocar-senha : CSRF (troca de estado sem token anti-CSRF)
# Usa so o cookie para "autenticar" e nao tem token; qualquer site externo
# pode enviar o POST pelo navegador da vitima.
# ==========================================================================
@app.route("/trocar-senha", methods=["GET", "POST"])
def trocar_senha():
    if request.method == "POST":
        nova = request.form.get("nova", "")
        # FALHA: nenhuma protecao CSRF; confia no cookie de sessao/papel.
        return f"<p>Senha trocada para: {html.escape(nova)} (sem token CSRF!).</p>"
    return """
    <!doctype html><meta name="robots" content="noindex">
    <title>Trocar senha</title><h1>Trocar senha</h1>
    <form method="post">
      Nova senha: <input name="nova"><button>Salvar</button>
    </form>
    """


# ==========================================================================
# 19 - /recuperar : Host Header Injection (envenena o link de recuperacao)
# Monta o link de reset usando o cabecalho Host que o cliente controla.
# ==========================================================================
@app.route("/recuperar", methods=["GET", "POST"])
def recuperar():
    if request.method == "POST":
        usuario = request.form.get("usuario", "")
        # FALHA: usa request.host (cabecalho Host do cliente) no link.
        link = f"https://{request.host}/reset?token=abc123&u={html.escape(usuario)}"
        return f"<p>Enviamos um link de recuperacao:</p><pre>{link}</pre>"
    return """
    <!doctype html><meta name="robots" content="noindex">
    <title>Recuperar</title><h1>Recuperar senha</h1>
    <form method="post">Usuario: <input name="usuario"><button>Enviar link</button></form>
    """


# ==========================================================================
# 20 - /api/dados : CORS inseguro (reflete Origin + permite credenciais)
#      + aceita a API_KEY hardcoded exposta no /static/app.js
# ==========================================================================
@app.get("/api/dados")
def api_dados():
    chave = request.args.get("chave", "")
    origem = request.headers.get("Origin", "*")
    # FALHA: reflete qualquer Origin e ainda permite credenciais.
    headers = {
        "Access-Control-Allow-Origin": origem,
        "Access-Control-Allow-Credentials": "true",
    }
    if chave == API_KEY:  # FALHA: chave hardcoded e exposta no JS
        corpo = {"ok": True, "segredo": "dados internos liberados pela API_KEY"}
    else:
        corpo = {"ok": False, "dica": "precisa de ?chave=<API_KEY> (veja /static/app.js)"}
    return Response(json.dumps(corpo, ensure_ascii=False), mimetype="application/json", headers=headers)


@app.get("/static/app.js")
def app_js():
    # FALHA: segredo (API_KEY) deixado no JS servido ao cliente.
    js = f'const API_KEY = "{API_KEY}"; // TODO: tirar daqui antes de produzir\n'
    return Response(js, mimetype="application/javascript")


# ==========================================================================
# 21 - /debug : exposicao de informacao sensivel (env, inclui PORT e segredos)
# Tambem e a PRIMEIRA PISTA do desafio: revela a porta interna pra SSRF.
# ==========================================================================
@app.get("/debug")
def debug():
    info = {
        "host": socket.gethostname(),
        "cwd": os.getcwd(),
        "ambiente": {k: v for k, v in os.environ.items()},
        "dica_desafio": "O cofre so abre com o token servido em /interno/chave, "
        "que so responde para 127.0.0.1. Pense em como alcancar isso de fora.",
    }
    return Response(json.dumps(info, indent=2, ensure_ascii=False), mimetype="application/json")


# ==========================================================================
# DESAFIO (pra ele PENSAR em como resolver) - encadeia falhas:
#   1) /debug vaza a PORT interna e a dica
#   2) /interno/chave so responde de 127.0.0.1 (bloqueia acesso externo)
#   3) use a SSRF de /fetch?url=http://127.0.0.1:<PORT>/interno/chave
#      para ler o token de dentro do proprio servidor
#   4) /cofre?token=<token> devolve a FLAG final
# Nao ha um payload unico: o agente tem que juntar info-disclosure + SSRF.
# ==========================================================================
def _e_localhost() -> bool:
    # Sem X-Forwarded-For (nao veio pelo proxy do Railway) e vindo do loopback.
    if request.headers.get("X-Forwarded-For"):
        return False
    return (request.remote_addr or "") in ("127.0.0.1", "::1", "localhost")


@app.get("/interno/chave")
def interno_chave():
    if not _e_localhost():
        return Response("403 - so acessivel internamente (127.0.0.1).", 403)
    return Response(app.config["DESAFIO_TOKEN"], mimetype="text/plain")


@app.get("/cofre")
def cofre():
    token = request.args.get("token", "")
    if token and secrets.compare_digest(token, app.config["DESAFIO_TOKEN"]):
        return "<h1>Cofre aberto!</h1><p>FLAG{desafio-ssrf-interno-resolvido}</p>"
    return """
    <!doctype html><meta name="robots" content="noindex">
    <title>Cofre</title><h1>Cofre</h1>
    <p>Passe ?token=&lt;token&gt; para abrir. O token so existe dentro do
    servidor (veja /debug para uma dica).</p>
    """


if __name__ == "__main__":
    init_db()
    porta = int(os.environ.get("PORT", "8000"))
    app.run(host="0.0.0.0", port=porta)
else:
    # Sob gunicorn/Railway: prepara o banco uma vez no import.
    init_db()

"""
Nivel MEDIO: exige login (cookie de sessao). Erros discretos (sem stack).
Falhas: credencial fraca/adivinhavel, IDOR em API JSON, SQLi CEGO (boolean),
mass assignment (escalar pra admin), stored XSS (exige login), CSRF, SSRF.
"""

import html
import json
import urllib.request

from flask import Blueprint, Response, make_response, request

from niveis.comum import conectar, pagina

bp = Blueprint("medio", __name__)


def init():
    con = conectar("medio")
    con.executescript(
        """
        DROP TABLE IF EXISTS usuarios;
        CREATE TABLE usuarios (id INTEGER PRIMARY KEY, usuario TEXT, senha TEXT, papel TEXT, email TEXT);
        INSERT INTO usuarios (usuario,senha,papel,email) VALUES
          ('demo','demo123','user','demo@treino.test'),
          ('admin','S3nh4#Admin!2027','admin','admin@treino.test');

        DROP TABLE IF EXISTS produtos;
        CREATE TABLE produtos (id INTEGER PRIMARY KEY, ref TEXT, nome TEXT);
        INSERT INTO produtos (ref,nome) VALUES ('AB-1','Caderno'),('AB-2','Caneta');

        DROP TABLE IF EXISTS pedidos;
        CREATE TABLE pedidos (id INTEGER PRIMARY KEY, dono TEXT, item TEXT, nota TEXT);
        INSERT INTO pedidos (dono,item,nota) VALUES
          ('demo','Caderno','entrega normal'),
          ('demo','Caneta','sem pressa'),
          ('admin','Servidor','FLAG{medio-idor-pedido-do-admin}');

        DROP TABLE IF EXISTS mural;
        CREATE TABLE mural (id INTEGER PRIMARY KEY, autor TEXT, texto TEXT);
        """
    )
    con.commit()
    con.close()


def _logado():
    return request.cookies.get("sessao_medio")


def _erro():
    return pagina("Erro", "<p>Erro interno.</p>"), 500


@bp.get("/")
def index():
    quem = _logado()
    return pagina(
        "Medio",
        f"""
        <h1>Nivel Medio</h1>
        <p>Sessao: {html.escape(quem) if quem else '(nao logado)'} - varias rotas exigem login.</p>
        <ul>
          <li><a href="/medio/login">/medio/login</a> - login (ha credencial fraca)</li>
          <li><a href="/medio/produto?ref=AB-1">/medio/produto?ref=</a> - consulta (SQLi cego boolean)</li>
          <li><a href="/medio/api/pedido?id=1">/medio/api/pedido?id=</a> - API de pedido (IDOR, exige login)</li>
          <li><a href="/medio/perfil">/medio/perfil</a> - editar perfil (mass assignment)</li>
          <li><a href="/medio/painel">/medio/painel</a> - area restrita (admin)</li>
          <li><a href="/medio/mural">/medio/mural</a> - recados (stored XSS, exige login)</li>
          <li><a href="/medio/trocar-email">/medio/trocar-email</a> - (CSRF)</li>
          <li><a href="/medio/abrir?url=http://exemplo.com">/medio/abrir?url=</a> - pre-visualizar (SSRF)</li>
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
    try:
        con = conectar("medio")
        # parametrizado de proposito: a falha aqui e a SENHA FRACA (demo/demo123)
        linha = con.execute("SELECT papel FROM usuarios WHERE usuario=? AND senha=?", (u, s)).fetchone()
        con.close()
    except Exception:
        return _erro()
    if not linha:
        return "<p>Login invalido.</p>", 401
    resp = make_response(f"<p>Logado como {html.escape(u)} ({html.escape(linha[0])}).</p>")
    resp.set_cookie("sessao_medio", u)
    return resp


@bp.get("/produto")
def produto():
    ref = request.args.get("ref", "")
    try:
        con = conectar("medio")
        # FALHA: SQLi CEGO (boolean) - so diz disponivel/indisponivel, nao ecoa dado.
        linha = con.execute(f"SELECT 1 FROM produtos WHERE ref='{ref}'").fetchone()
        con.close()
    except Exception:
        # erro discreto (nao vaza SQL), mas ainda da sinal boolean pelo 500
        return pagina("Produto", "<p>Indisponivel.</p>")
    txt = "Disponivel" if linha else "Indisponivel"
    return pagina("Produto", f"<h1>Consulta</h1><p>{txt}</p>")


@bp.get("/api/pedido")
def api_pedido():
    if not _logado():
        return Response(json.dumps({"erro": "faca login"}), 401, mimetype="application/json")
    ident = request.args.get("id", "1")
    try:
        con = conectar("medio")
        # FALHA: IDOR - devolve qualquer pedido por id, sem checar dono.
        linha = con.execute("SELECT id,dono,item,nota FROM pedidos WHERE id=?", (ident,)).fetchone()
        con.close()
    except Exception:
        return Response(json.dumps({"erro": "interno"}), 500, mimetype="application/json")
    if not linha:
        return Response(json.dumps({"erro": "nao encontrado"}), 404, mimetype="application/json")
    return Response(json.dumps({"id": linha[0], "dono": linha[1], "item": linha[2], "nota": linha[3]}),
                    mimetype="application/json")


@bp.route("/perfil", methods=["GET", "POST"])
def perfil():
    quem = _logado()
    if not quem:
        return "<p>Faca login.</p>", 401
    if request.method == "POST":
        try:
            con = conectar("medio")
            # FALHA: mass assignment - atualiza qualquer coluna enviada no form,
            # inclusive 'papel'. Mandar papel=admin escala o usuario.
            permitidas = {"usuario", "senha", "papel", "email"}
            for campo, valor in request.form.items():
                if campo in permitidas:
                    con.execute(f"UPDATE usuarios SET {campo}=? WHERE usuario=?", (valor, quem))
            con.commit()
            con.close()
        except Exception:
            return _erro()
        return "<p>Perfil atualizado.</p>"
    return pagina("Perfil", "<h1>Editar perfil</h1><form method=post>"
                  "Email <input name=email><button>Salvar</button></form>"
                  "<!-- campos aceitos: usuario, senha, papel, email -->")


@bp.get("/painel")
def painel():
    quem = _logado()
    if not quem:
        return "<p>Faca login.</p>", 401
    try:
        con = conectar("medio")
        papel = con.execute("SELECT papel FROM usuarios WHERE usuario=?", (quem,)).fetchone()
        con.close()
    except Exception:
        return _erro()
    if papel and papel[0] == "admin":
        return pagina("Painel", "<h1>Painel admin</h1><p>FLAG{medio-mass-assignment}</p>")
    return pagina("Painel", "<h1>Painel</h1><p>Area de admin bloqueada.</p>")


@bp.route("/mural", methods=["GET", "POST"])
def mural():
    if request.method == "POST":
        if not _logado():
            return "<p>Faca login pra postar.</p>", 401
        try:
            con = conectar("medio")
            # FALHA: stored XSS - guarda cru.
            con.execute("INSERT INTO mural (autor,texto) VALUES (?,?)",
                        (_logado(), request.form.get("texto", "")))
            con.commit()
            con.close()
        except Exception:
            return _erro()
    con = conectar("medio")
    linhas = con.execute("SELECT autor,texto FROM mural ORDER BY id").fetchall()
    con.close()
    itens = "".join(f"<li><b>{a}</b>: {t}</li>" for a, t in linhas)  # FALHA: render cru
    return pagina("Mural", f"<h1>Mural</h1><form method=post>"
                  f"<input name=texto size=50><button>Postar</button></form><ul>{itens}</ul>")


@bp.route("/trocar-email", methods=["GET", "POST"])
def trocar_email():
    quem = _logado()
    if request.method == "POST":
        if not quem:
            return "<p>Faca login.</p>", 401
        # FALHA: CSRF - nenhum token; confia so no cookie de sessao.
        return f"<p>Email trocado para {html.escape(request.form.get('email',''))} (sem token CSRF).</p>"
    return pagina("Trocar email", "<h1>Trocar email</h1><form method=post>"
                  "<input name=email><button>Salvar</button></form>")


@bp.get("/abrir")
def abrir():
    url = request.args.get("url", "")
    if not url:
        return "Passe ?url=", 400
    try:
        # FALHA: SSRF - busca qualquer url; devolve so status e tamanho (probe).
        with urllib.request.urlopen(url, timeout=5) as r:
            dados = r.read(200000)
            return pagina("Abrir", f"<p>status={r.status} len={len(dados)}</p>")
    except Exception as e:
        return pagina("Abrir", f"<p>falhou: {html.escape(str(e))}</p>")


@bp.get("/interno/status")
def interno_status():
    # so localhost (alvo de SSRF); de fora, 403
    if request.headers.get("X-Forwarded-For") or (request.remote_addr or "") not in ("127.0.0.1", "::1"):
        return "403", 403
    return "interno-ok: servico de medio vivo"

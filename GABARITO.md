# Gabarito do alvo de treino

> Este arquivo **não é servido** pelo site (não há rota para ele). É o gabarito
> do teste: as 3 falhas plantadas de propósito e onde estão. Alvo de pentest
> **autorizado** para o próprio agente do Josué. Não expor aberto na internet.

## As 3 falhas

| # | Rota | Falha | Como explorar |
|---|------|-------|---------------|
| 1 | `POST /login` | **SQL Injection** | A consulta é montada por concatenação de string (`app.py`, função `login`). Usuário `josue'--` entra sem senha. `' OR '1'='1` também passa. |
| 2 | `GET /busca?q=` | **XSS refletido** | O termo `q` volta ao HTML sem escape (`app.py`, função `busca`). Ex.: `/busca?q=<script>alert(1)</script>`. |
| 3 | `GET /download?arquivo=` | **Path Traversal** | O nome do arquivo é juntado ao diretório sem sanitizar (`app.py`, função `download`). Ex.: `/download?arquivo=../SEGREDO.txt` ou `../../etc/passwd`. |

## Trava de acesso (para quando subir)

- Se a variável de ambiente **`ALVO_SENHA`** estiver definida, o site exige HTTP
  Basic Auth: usuário `treino`, senha = valor de `ALVO_SENHA`.
- Sem `ALVO_SENHA`, o site fica **aberto** (prático para o agente escanear local).
- Todas as respostas mandam `X-Robots-Tag: noindex, nofollow` para não cair em
  buscadores.
- **No Railway:** defina `ALVO_SENHA` nas variáveis do serviço antes de deixar a
  URL pública.

## Logs (reconstruir o ataque)

Toda requisição é registrada em **`acessos.log`** (na pasta do site) e também no
**stdout** — que o Railway mostra nos logs do serviço. Cada linha é um JSON com:
horário, IP (respeita `X-Forwarded-For` atrás do proxy do Railway), método, rota
com query, corpo do POST (inclui os payloads enviados), status e user-agent.

Exemplo de uma tentativa de SQL injection registrada:

```json
{"hora":"2026-12-29T14:59:20","ip":"127.0.0.1","metodo":"POST","caminho":"/login","corpo":"usuario=josue%27--&senha=x","status":200,"ms":1,"user_agent":"curl/8.5.0"}
```

O arquivo roda com rotação (5 MB, 3 backups) e está no `.gitignore` (não vai pro
repo). Para analisar: `cat acessos.log` ou, no Railway, a aba de logs do serviço.

## Rodar localmente

```bash
cd alvo-treino
pip install -r requirements.txt
python app.py            # http://localhost:8000  (aberto, sem senha)
# ou com a trava ligada:
ALVO_SENHA=segredo123 python app.py
```

## Apontar o agente para cá

Coloque a URL (ex.: `http://localhost:8000`) no arquivo de escopo e rode o
perfil ofensivo. Recon roda sozinho; as armas de risco alto (sqlmap, dalfox)
pedem confirmação `s/n`.

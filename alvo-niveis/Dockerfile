# Alvo de treino vulneravel por NIVEIS (pentest autorizado). NAO expor aberto.
FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
ENV PORT=8000
EXPOSE 8000
# 1 worker + threads: o SSRF do nivel pro/dificil faz o app chamar a si mesmo.
CMD gunicorn --bind 0.0.0.0:${PORT} --workers 1 --threads 4 app:app

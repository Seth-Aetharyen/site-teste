# Site de treino vulneravel 2 (alvo de pentest autorizado). NAO expor aberto.
FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .

# Railway injeta a porta em $PORT; cai para 8000 fora dele.
ENV PORT=8000
EXPOSE 8000

# 1 worker basta para um alvo de treino. init_db roda no import de app.
CMD gunicorn --bind 0.0.0.0:${PORT} --workers 1 --threads 4 app:app

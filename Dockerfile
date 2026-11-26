FROM python:3.12-slim

WORKDIR /app

COPY server.py ./

ENTRYPOINT ["python3", "-u", "/app/server.py"]

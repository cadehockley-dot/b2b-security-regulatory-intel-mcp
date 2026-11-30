FROM python:3.12-slim

LABEL io.modelcontextprotocol.server.name="io.github.cadehockley-dot/b2b-security-regulatory-intel-mcp"
LABEL org.opencontainers.image.source="https://github.com/cadehockley-dot/b2b-security-regulatory-intel-mcp"
LABEL org.opencontainers.image.description="Zero-dependency MCP server bridging AI agents to 9 live public Apify Pay-per-Event Actors."
LABEL org.opencontainers.image.licenses="MIT"

WORKDIR /app

COPY server.py /app/server.py

ENV PYTHONUNBUFFERED=1

ENTRYPOINT ["python3", "-u", "/app/server.py"]

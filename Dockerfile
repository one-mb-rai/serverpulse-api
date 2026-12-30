FROM python:3.12-slim

WORKDIR /app
COPY server.py /app/server.py

ENV CONTROL_API_CONFIG=/config/config.json
EXPOSE 8787

CMD ["python3", "/app/server.py"]

FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

COPY server.py .

RUN useradd -m -u 10001 ctf
USER ctf

EXPOSE 1644

CMD ["python", "server.py"]
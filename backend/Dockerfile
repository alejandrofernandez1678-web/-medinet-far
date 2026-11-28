# syntax=docker/dockerfile:1
# ---------- Etapa 1: construcción (herramientas de compilación que NO llegan a producción) ----------
FROM python:3.12-alpine AS builder
WORKDIR /build
RUN apk add --no-cache build-base libffi-dev postgresql-dev
COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

# ---------- Etapa 2: imagen final mínima ----------
FROM python:3.12-alpine
# apk upgrade: aplica parches de seguridad del SO publicados después de la imagen base (hallazgos Trivy)
RUN apk upgrade --no-cache \
    && apk add --no-cache libpq \
    && python -m pip uninstall -y pip \
    && addgroup -S -g 10001 app \
    && adduser -S -D -H -u 10001 -G app app
WORKDIR /app
COPY --from=builder /install /usr/local
COPY app ./app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# Prohibido ejecutar como root
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health',timeout=2).status==200 else 1)"
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*", "--no-server-header"]

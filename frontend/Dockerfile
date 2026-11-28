# Imagen oficial de Nginx que corre SIN privilegios de root (puerto 8080).
FROM nginxinc/nginx-unprivileged:1.29-alpine
# Parches de seguridad del SO (hallazgos Trivy); se vuelve a usuario sin privilegios abajo
USER root
RUN apk upgrade --no-cache
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY index.html app.js estilos.css /usr/share/nginx/html/
USER 101
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1

# MediNet-Core · Módulo FAR (Farmacia e Insumos)

Backend seguro del módulo de Farmacia e Insumos de MediNet-Core, desplegado en **Alta Disponibilidad
(Multi-AZ) en AWS Academy** mediante **Terraform**, con pipeline **DevSecOps** en GitHub Actions.
Desarrollo Seguro (CI3064) · EVA03.

---

## 1. Arquitectura

```
Internet
   │  https://<subdominio>.duckdns.org   (certificado Let's Encrypt importado en ACM)
   ▼
┌─────────────────────────── VPC 10.20.0.0/16 ────────────────────────────┐
│  Subredes públicas (AZ-a, AZ-b)                                         │
│    ALB  :80 → 301 a HTTPS   :443 TLS 1.2/1.3   [SG-ALB]   NAT Gateway   │
│        │ /api/* /docs /health → TG backend (8000)                       │
│        │ /*                   → TG frontend (8080)                      │
│  Subredes privadas de aplicación                                        │
│    EC2 nodo-a (AZ-a)  [SG-APP]        EC2 nodo-b (AZ-b)  [SG-APP]       │
│      backend FastAPI + frontend Nginx  (Docker, no root, read-only)     │
│        │ 5432 (TLS obligatorio)                                         │
│  Subredes privadas de datos (sin ruta a Internet)                       │
│    Amazon RDS PostgreSQL 16  [SG-RDS]  cifrado en reposo, no público    │
└─────────────────────────────────────────────────────────────────────────┘
SG chaining:  Internet → SG-ALB (80/443) → SG-APP (8000/8080) → SG-RDS (5432)
Secretos: SSM Parameter Store (SecureString) leídos por LabInstanceProfile.
```

**Flujo de aprovisionamiento:** `git push` → GitHub Actions (Gitleaks → pytest + Bandit + pip-audit →
Terraform validate + Checkov → build + Trivy → GHCR) → `aws ssm send-command` ejecuta `/opt/far/deploy.sh <tag>`
en los nodos de a uno (rolling). La infraestructura se crea solo con `terraform apply` (cero consola).

## 2. Controles de seguridad (dónde está cada uno)

| Control | Implementación | Archivo |
|---|---|---|
| Validación de entradas (whitelisting) | Pydantic `extra=forbid` + regex estrictas; RUT con dígito verificador | `backend/app/schemas.py` |
| Anti SQL Injection | ORM SQLAlchemy con parámetros enlazados (sin SQL concatenado) | `routers/*.py` |
| Contraseñas | Argon2id + bloqueo 15 min tras 5 intentos (estado en RDS, válido entre nodos) | `security.py`, `routers/auth.py` |
| Sesión | JWT HS256, 15 min, algoritmo fijado (rechaza `alg=none`), rol leído desde la BD | `security.py` |
| RBAC | ADMIN / QUIMICO_FARMACEUTICO / TECNICO; controlados solo por Q.F. | `security.py`, `services.py` |
| Dato de salud (RUT) | AES-256-GCM en reposo + HMAC (índice ciego) + enmascarado `**.***.678-5` | `security.py`, `routers/farmacia.py` |
| Logs | JSON estructurado; cualquier RUT se enmascara antes de escribirse | `logs.py` |
| Errores | 500 genérico con `error_id`, sin stack trace; 422 sin reflejar valores | `main.py` |
| Cabeceras HTTP | HSTS, CSP, X-Frame-Options, nosniff, Referrer-Policy; CORS solo al FQDN | `main.py`, `frontend/nginx.conf` |
| **Concurrencia (regla crítica)** | Transacción ACID + `SELECT … FOR UPDATE` + `CHECK cantidad>=0` + `UNIQUE receta_id` | `services.py`, `models.py` |
| Auditoría | `movimientos_stock` append-only con hash encadenado + trigger que bloquea UPDATE/DELETE | `audit.py`, `main.py` |
| Contenedores | Multi-stage, Alpine, usuario no root, sin pip, read-only, `cap-drop ALL` | `backend/Dockerfile` |
| Cifrado en tránsito | TLS 1.2/1.3 en ALB; `rds.force_ssl=1` + `sslmode=require` | `infra/alb.tf`, `infra/rds.tf` |
| Cifrado en reposo | RDS `storage_encrypted`, EBS cifrado, SSM SecureString (KMS) | `infra/*.tf` |
| Host | IMDSv2 obligatorio, sin IP pública, sin SSH (SSM) | `infra/ec2.tf` |

## 3. Despliegue paso a paso

### 3.1 Requisitos (ya instalados en este equipo)
Git, Python 3.12, Terraform, AWS CLI.

### 3.2 Repositorio y pipeline
1. Crear un repositorio en GitHub y subir este proyecto (`git push`).
2. El pipeline corre solo. Tras el primer build exitoso: GitHub → *Packages* → `far-backend` y `far-frontend`
   → *Package settings* → **Change visibility → Public** (las EC2 descargan las imágenes sin credenciales).

### 3.3 Credenciales de AWS Academy
*Start Lab* → *AWS Details* → *AWS CLI: Show*. En PowerShell:
```powershell
$env:AWS_ACCESS_KEY_ID="..."; $env:AWS_SECRET_ACCESS_KEY="..."; $env:AWS_SESSION_TOKEN="..."; $env:AWS_DEFAULT_REGION="us-east-1"
aws sts get-caller-identity
```

### 3.4 Dominio y certificado
1. Crear el subdominio en https://www.duckdns.org (ej. `medinet-far`) y copiar el token.
2. ```powershell
   $env:DUCKDNS_TOKEN = "<token>"      # solo en la sesión
   .\pruebas\obtener_certificado.ps1 -Dominio medinet-far.duckdns.org -Email <correo_del_equipo>
   ```
   Copiar el `certificate_arn` que imprime.

### 3.5 Infraestructura
```powershell
cd infra
copy terraform.tfvars.example terraform.tfvars   # completar dominio, certificate_arn e imágenes
terraform init
terraform apply          # ~10-15 min (RDS es lo más lento)
cd ..
.\pruebas\actualizar_duckdns.ps1 -Subdominio medinet-far -AlbDns (terraform -chdir=infra output -raw alb_dns)
terraform -chdir=infra output -raw admin_password   # clave del admin inicial
```
En AWS, Swagger (`/docs`) queda **desactivado** (corrección DAST: cargaba scripts desde un CDN externo); el contrato sigue en `https://<FQDN>/openapi.json`. Para usar Swagger, levantar el entorno local (`docker compose up`, que define `EXPONER_DOCS=true`) y abrir `http://localhost:8000/docs` → `POST /api/v1/auth/login` → **Authorize**.

### 3.6 Activar el despliegue continuo
GitHub → *Settings* → *Secrets and variables* → *Actions*:
- **Secrets:** `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` (actualizar en cada sesión del Lab).
- **Variables:** `FQDN = medinet-far.duckdns.org`, `DEPLOY_ENABLED = true`.

Cada `git push` a `main` despliega la imagen con tag `<sha>` en ambos nodos.

## 4. Pruebas en ambiente controlado (evidencias para el informe)

| Prueba | Comando |
|---|---|
| Unitarias/integración | `cd backend; .venv\Scripts\python -m pytest -v` (la concurrencia corre con PostgreSQL en CI) |
| Ataque controlado | `cd backend; .venv\Scripts\python ..\pruebas\ataque_controlado.py --url https://<fqdn> --email admin@medinet-far.cl --password <clave>` |
| Failover | `.\pruebas\failover.ps1 -Url https://<fqdn>` y en otra ventana `aws ec2 stop-instances --instance-ids <id>` |
| DAST (OWASP ZAP) | GitHub → *Actions* → **DAST OWASP ZAP** → *Run workflow*; descargar los reportes (artifacts) |
| Escaneo IaC | Job `iac` del pipeline (Checkov) |
| HTTPS / redirección | `curl.exe -I http://<fqdn>` → `301`; candado válido en el navegador |
| SG chaining | Intentar conectar directo a la IP privada / RDS desde fuera: no hay ruta ni regla |

Al terminar: `terraform -chdir=infra destroy`.

## 5. Triaging del escaneo IaC (Checkov)
Resultado local: **99 controles aprobados, 0 fallidos**. 13 controles se aceptan como riesgo documentado en
`infra/.checkov.yaml` (cada uno con su justificación), principalmente por restricciones de AWS Academy
(no se pueden crear roles IAM ni WAF) y por ser un laboratorio efímero (protección contra borrado).

## 6. Triaging SCA (pip-audit)
La primera versión de dependencias tenía vulnerabilidades conocidas en PyJWT, cryptography y Starlette.
Se actualizaron a versiones corregidas y el pipeline bloquea cualquier regresión.

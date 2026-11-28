# Secretos generados por Terraform y guardados como SecureString (cifrados con KMS) en SSM Parameter Store.
# Las EC2 los leen al arrancar usando LabInstanceProfile. Nunca aparecen en el repositorio.
# Nota: el estado de Terraform (terraform.tfstate) los contiene, por eso está en .gitignore.

resource "random_password" "db" {
  length  = 32
  special = false
}

resource "random_password" "jwt" {
  length  = 64
  special = false
}

resource "random_password" "hmac" {
  length  = 48
  special = false
}

resource "random_id" "data_key" {
  byte_length = 32 # llave AES-256
}

resource "random_password" "admin" {
  length           = 20
  special          = true
  override_special = "-_."
  min_upper        = 2
  min_lower        = 2
  min_numeric      = 2
}

locals {
  parametros = {
    database_url   = "postgresql+psycopg://farapp:${random_password.db.result}@${aws_db_instance.far.address}:5432/far?sslmode=require"
    jwt_secret     = random_password.jwt.result
    hmac_key       = random_password.hmac.result
    data_key       = random_id.data_key.b64_std
    admin_email    = var.admin_email
    admin_password = random_password.admin.result
    cors_origins   = "https://${var.dominio}"
  }
}

resource "aws_ssm_parameter" "secretos" {
  for_each = nonsensitive(toset(keys(local.parametros)))
  name     = "/${var.proyecto}/${each.key}"
  type     = "SecureString"
  value    = local.parametros[each.key]
}

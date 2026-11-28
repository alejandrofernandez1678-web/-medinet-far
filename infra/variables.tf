variable "region" {
  description = "Región de AWS Academy"
  type        = string
  default     = "us-east-1"
}

variable "proyecto" {
  description = "Prefijo de nombres de recursos"
  type        = string
  default     = "medinet-far"
}

variable "vpc_cidr" {
  type    = string
  default = "10.20.0.0/16"
}

variable "dominio" {
  description = "FQDN público del módulo (ej: medinet-far.duckdns.org)"
  type        = string
}

variable "certificate_arn" {
  description = "ARN del certificado TLS importado en ACM (ver pruebas/obtener_certificado.ps1)"
  type        = string
}

variable "imagen_backend" {
  description = "Repositorio de la imagen del backend en GHCR (sin tag)"
  type        = string
}

variable "imagen_frontend" {
  description = "Repositorio de la imagen del frontend en GHCR (sin tag)"
  type        = string
}

variable "imagen_tag" {
  description = "Tag inicial de las imágenes"
  type        = string
  default     = "latest"
}

variable "instance_type" {
  type    = string
  default = "t3.micro"
}

variable "db_instance_class" {
  type    = string
  default = "db.t3.micro"
}

variable "rds_multi_az" {
  description = "Réplica en espera Multi-AZ de RDS (aumenta el tiempo de creación; activar si el Lab lo permite)"
  type        = bool
  default     = false
}

variable "admin_email" {
  description = "Usuario administrador inicial de la API"
  type        = string
  default     = "admin@medinet-far.cl"
}

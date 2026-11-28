terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.80"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

# Credenciales: se toman de las variables de entorno de la sesión de AWS Academy
# (AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY / AWS_SESSION_TOKEN). Nunca en el código.
provider "aws" {
  region = var.region
  default_tags {
    tags = {
      Project = var.proyecto
      Modulo  = "FAR"
    }
  }
}

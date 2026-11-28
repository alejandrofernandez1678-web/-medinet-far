resource "aws_db_subnet_group" "far" {
  name       = "${var.proyecto}-db-subnets"
  subnet_ids = aws_subnet.datos[*].id # DB Subnet Group en 2 AZ
}

# Obliga a que toda conexión a la BD use TLS (cifrado en tránsito también dentro de la VPC).
resource "aws_db_parameter_group" "pg16" {
  name   = "${var.proyecto}-pg16"
  family = "postgres16"
  parameter {
    name  = "rds.force_ssl"
    value = "1"
  }
}

resource "aws_db_instance" "far" {
  identifier                      = "${var.proyecto}-db"
  engine                          = "postgres"
  engine_version                  = "16"
  instance_class                  = var.db_instance_class
  allocated_storage               = 20
  storage_type                    = "gp3"
  storage_encrypted               = true # cifrado en reposo (AES-256, KMS)
  db_name                         = "far"
  username                        = "farapp"
  password                        = random_password.db.result
  db_subnet_group_name            = aws_db_subnet_group.far.name
  vpc_security_group_ids          = [aws_security_group.rds.id]
  parameter_group_name            = aws_db_parameter_group.pg16.name
  publicly_accessible             = false # sin acceso público
  multi_az                        = var.rds_multi_az
  enabled_cloudwatch_logs_exports = ["postgresql", "upgrade"] # logs de la BD hacia CloudWatch (trazabilidad)
  backup_retention_period         = 1
  copy_tags_to_snapshot           = true
  auto_minor_version_upgrade      = true
  apply_immediately               = true
  skip_final_snapshot             = true # entorno académico efímero
  deletion_protection             = false
}

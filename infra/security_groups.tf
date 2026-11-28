# Encadenamiento estricto de Security Groups (SG chaining):
#   Internet --(80/443)--> SG-ALB --(8000/8080)--> SG-APP --(5432)--> SG-RDS
# Las EC2 no tienen IP pública ni SSH: la administración es vía AWS Systems Manager (SSM).

resource "aws_security_group" "alb" {
  name        = "${var.proyecto}-alb-sg"
  description = "ALB publico: solo HTTP (redireccion) y HTTPS"
  vpc_id      = aws_vpc.main.id
}

resource "aws_security_group" "app" {
  name        = "${var.proyecto}-app-sg"
  description = "Nodos EC2: solo trafico proveniente del ALB"
  vpc_id      = aws_vpc.main.id
}

resource "aws_security_group" "rds" {
  name        = "${var.proyecto}-rds-sg"
  description = "RDS: solo PostgreSQL desde los nodos de aplicacion"
  vpc_id      = aws_vpc.main.id
}

# ---------- ALB ----------
resource "aws_vpc_security_group_ingress_rule" "alb_https" {
  security_group_id = aws_security_group.alb.id
  description       = "HTTPS desde Internet"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_vpc_security_group_ingress_rule" "alb_http" {
  security_group_id = aws_security_group.alb.id
  description       = "HTTP desde Internet solo para redirigir a HTTPS"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
}

resource "aws_vpc_security_group_egress_rule" "alb_a_backend" {
  security_group_id            = aws_security_group.alb.id
  description                  = "ALB hacia backend"
  referenced_security_group_id = aws_security_group.app.id
  ip_protocol                  = "tcp"
  from_port                    = 8000
  to_port                      = 8000
}

resource "aws_vpc_security_group_egress_rule" "alb_a_frontend" {
  security_group_id            = aws_security_group.alb.id
  description                  = "ALB hacia frontend"
  referenced_security_group_id = aws_security_group.app.id
  ip_protocol                  = "tcp"
  from_port                    = 8080
  to_port                      = 8080
}

# ---------- Nodos de aplicación ----------
resource "aws_vpc_security_group_ingress_rule" "app_backend" {
  security_group_id            = aws_security_group.app.id
  description                  = "Backend solo desde el ALB"
  referenced_security_group_id = aws_security_group.alb.id
  ip_protocol                  = "tcp"
  from_port                    = 8000
  to_port                      = 8000
}

resource "aws_vpc_security_group_ingress_rule" "app_frontend" {
  security_group_id            = aws_security_group.app.id
  description                  = "Frontend solo desde el ALB"
  referenced_security_group_id = aws_security_group.alb.id
  ip_protocol                  = "tcp"
  from_port                    = 8080
  to_port                      = 8080
}

resource "aws_vpc_security_group_egress_rule" "app_https" {
  security_group_id = aws_security_group.app.id
  description       = "HTTPS saliente via NAT: descarga de imagenes (GHCR), paquetes y SSM"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_vpc_security_group_egress_rule" "app_a_rds" {
  security_group_id            = aws_security_group.app.id
  description                  = "Nodos hacia PostgreSQL"
  referenced_security_group_id = aws_security_group.rds.id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
}

# ---------- RDS ----------
resource "aws_vpc_security_group_ingress_rule" "rds_desde_app" {
  security_group_id            = aws_security_group.rds.id
  description                  = "PostgreSQL solo desde el SG de los nodos backend"
  referenced_security_group_id = aws_security_group.app.id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
}

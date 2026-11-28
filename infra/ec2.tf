data "aws_ssm_parameter" "al2023" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

# 2 nodos en Zonas de Disponibilidad distintas, en subredes privadas (sin IP pública).
resource "aws_instance" "app" {
  count                       = 2
  ami                         = data.aws_ssm_parameter.al2023.value
  instance_type               = var.instance_type
  subnet_id                   = aws_subnet.app[count.index].id
  vpc_security_group_ids      = [aws_security_group.app.id]
  iam_instance_profile        = "LabInstanceProfile" # rol provisto por AWS Academy (no se crean roles IAM)
  associate_public_ip_address = false
  monitoring                  = true
  ebs_optimized               = true

  metadata_options {
    http_tokens                 = "required" # IMDSv2 obligatorio (mitiga SSRF tipo Capital One)
    http_endpoint               = "enabled"
    http_put_response_hop_limit = 1 # los contenedores no alcanzan el servicio de metadatos
  }

  root_block_device {
    encrypted   = true
    volume_type = "gp3"
    volume_size = 20
  }

  user_data = templatefile("${path.module}/user_data.sh.tftpl", {
    region          = var.region
    proyecto        = var.proyecto
    nodo            = "nodo-${local.azs[count.index]}"
    imagen_backend  = var.imagen_backend
    imagen_frontend = var.imagen_frontend
    tag             = var.imagen_tag
  })
  user_data_replace_on_change = true

  tags = {
    Name = "${var.proyecto}-app-${count.index + 1}"
    Rol  = "far-app"
  }

  depends_on = [aws_ssm_parameter.secretos, aws_nat_gateway.nat, aws_route_table_association.app]
}

output "alb_dns" {
  description = "DNS del balanceador (apuntar el FQDN aquí)"
  value       = aws_lb.alb.dns_name
}

output "url" {
  value = "https://${var.dominio}"
}

output "instancias" {
  description = "Nodos y su zona de disponibilidad"
  value       = { for i in aws_instance.app : i.id => i.availability_zone }
}

output "rds_endpoint" {
  value = aws_db_instance.far.address
}

output "admin_email" {
  value = var.admin_email
}

output "admin_password" {
  description = "Ver con: terraform output -raw admin_password"
  value       = random_password.admin.result
  sensitive   = true
}

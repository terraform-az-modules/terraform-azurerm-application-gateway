output "application_gateway_id" {
  value       = module.application-gateway.application_gateway_id
  description = "The ID of the Application Gateway."
}

output "public_ip_id" {
  value       = module.application-gateway.public_ip
  description = "The ID of the Application Gateway public IP."
}

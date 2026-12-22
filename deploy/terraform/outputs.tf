output "load_balancer_dns_name" {
  description = "Point your gateway hostname here."
  value       = aws_lb.gateway.dns_name
}

output "gateway_security_group_id" {
  description = "The only group your MCP servers should accept connections from."
  value       = aws_security_group.gateway.id
}

output "audit_log_group" {
  description = "CloudWatch log group with the audit records."
  value       = aws_cloudwatch_log_group.gateway.name
}

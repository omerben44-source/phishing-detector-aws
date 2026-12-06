# ---------------------------------------------------------------------------
# Complete AWS Infrastructure & Observability Outputs
# ---------------------------------------------------------------------------

output "app_url" {
  description = "Public URL of the Email Phishing Detector behind the Application Load Balancer."
  value       = "http://${aws_lb.app.dns_name}"
}

output "health_check_url" {
  description = "Health check URL verified by the ALB Target Group."
  value       = "http://${aws_lb.app.dns_name}/health"
}

output "alb_dns_name" {
  description = "DNS name of the Application Load Balancer."
  value       = aws_lb.app.dns_name
}

output "ec2_instance_ids" {
  description = "IDs of the two HA EC2 instances across 2 Availability Zones."
  value       = aws_instance.web[*].id
}

output "vpc_id" {
  description = "ID of the custom VPC."
  value       = aws_vpc.main.id
}

output "availability_zones" {
  description = "Two Availability Zones used for HA deployment."
  value       = local.azs
}

output "public_subnet_ids" {
  description = "Public subnet IDs hosting ALB and EC2 instances."
  value       = aws_subnet.public[*].id
}

output "private_subnet_ids" {
  description = "Private subnet IDs isolating Amazon RDS."
  value       = aws_subnet.private[*].id
}

output "security_group_ids" {
  description = "Chained Security Group IDs (ALB -> EC2 -> RDS)."
  value = {
    alb = aws_security_group.alb.id
    ec2 = aws_security_group.ec2.id
    rds = aws_security_group.rds.id
  }
}

output "ec2_instance_profile_name" {
  description = "Least-privilege IAM Instance Profile attached to EC2 instances."
  value       = aws_iam_instance_profile.ec2_profile.name
}

output "rds_endpoint" {
  description = "Active PostgreSQL RDS host address."
  value       = local.db_host
}

output "rds_port" {
  description = "Active PostgreSQL RDS port."
  value       = local.db_port
}

output "cloudwatch_dashboard_url" {
  description = "Direct AWS Console URL to the CloudWatch Observability Dashboard."
  value       = "https://${var.aws_region}.console.aws.amazon.com/cloudwatch/home?region=${var.aws_region}#dashboards:name=${aws_cloudwatch_dashboard.main.dashboard_name}"
}

output "cloudwatch_log_groups" {
  description = "CloudWatch Log Group names for centralized application and bootstrap logs."
  value = {
    app       = aws_cloudwatch_log_group.app.name
    bootstrap = aws_cloudwatch_log_group.bootstrap.name
  }
}

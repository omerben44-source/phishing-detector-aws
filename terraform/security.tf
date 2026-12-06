# ---------------------------------------------------------------------------
# Strict 3-Tier Security Group Chaining:
#   Internet (0.0.0.0/0 :80) -> ALB SG -> EC2 SG (:8000) -> RDS SG (:5432)
# Zero direct internet access to EC2 (no port 22 SSH exposed) or RDS.
# ---------------------------------------------------------------------------

# 1. Application Load Balancer Security Group
resource "aws_security_group" "alb" {
  name        = "${var.project_name}-alb-sg"
  description = "Allows public HTTP traffic into the Application Load Balancer"
  vpc_id      = aws_vpc.main.id

  tags = {
    Name = "${var.project_name}-alb-sg"
  }
}

resource "aws_vpc_security_group_ingress_rule" "alb_http_in" {
  security_group_id = aws_security_group.alb.id
  description       = "Allow inbound HTTP from anywhere"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
}

resource "aws_vpc_security_group_egress_rule" "alb_to_ec2" {
  security_group_id            = aws_security_group.alb.id
  description                  = "Forward traffic strictly to EC2 instances on app port"
  referenced_security_group_id = aws_security_group.ec2.id
  ip_protocol                  = "tcp"
  from_port                    = var.app_port
  to_port                      = var.app_port
}

# 2. EC2 Web Instances Security Group
resource "aws_security_group" "ec2" {
  name        = "${var.project_name}-ec2-sg"
  description = "Allows app traffic strictly from the ALB Security Group"
  vpc_id      = aws_vpc.main.id

  tags = {
    Name = "${var.project_name}-ec2-sg"
  }
}

resource "aws_vpc_security_group_ingress_rule" "ec2_from_alb" {
  security_group_id            = aws_security_group.ec2.id
  description                  = "Allow HTTP app traffic ONLY from the ALB Security Group"
  referenced_security_group_id = aws_security_group.alb.id
  ip_protocol                  = "tcp"
  from_port                    = var.app_port
  to_port                      = var.app_port
}

resource "aws_vpc_security_group_egress_rule" "ec2_to_rds" {
  count = var.create_rds ? 1 : 0

  security_group_id            = aws_security_group.ec2.id
  description                  = "Allow PostgreSQL queries strictly to the Terraform-managed RDS Security Group"
  referenced_security_group_id = aws_security_group.rds.id
  ip_protocol                  = "tcp"
  from_port                    = var.existing_rds_port
  to_port                      = var.existing_rds_port
}

resource "aws_vpc_security_group_egress_rule" "ec2_to_existing_rds" {
  count = var.create_rds ? 0 : 1

  security_group_id = aws_security_group.ec2.id
  description       = "Allow PostgreSQL queries to a pre-created RDS endpoint within the VPC"
  cidr_ipv4         = var.vpc_cidr
  ip_protocol       = "tcp"
  from_port         = var.existing_rds_port
  to_port           = var.existing_rds_port
}

resource "aws_vpc_security_group_egress_rule" "ec2_dns_udp_out" {
  security_group_id = aws_security_group.ec2.id
  description       = "Allow DNS lookups (UDP 53) to the VPC Route 53 Resolver"
  cidr_ipv4         = var.vpc_cidr
  ip_protocol       = "udp"
  from_port         = 53
  to_port           = 53
}

resource "aws_vpc_security_group_egress_rule" "ec2_dns_tcp_out" {
  security_group_id = aws_security_group.ec2.id
  description       = "Allow DNS lookups (TCP 53) to the VPC Route 53 Resolver"
  cidr_ipv4         = var.vpc_cidr
  ip_protocol       = "tcp"
  from_port         = 53
  to_port           = 53
}

resource "aws_vpc_security_group_egress_rule" "ec2_https_out" {
  security_group_id = aws_security_group.ec2.id
  description       = "Allow outbound HTTPS for GitHub, PyPI, OS updates, and CloudWatch APIs"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_vpc_security_group_egress_rule" "ec2_http_out" {
  security_group_id = aws_security_group.ec2.id
  description       = "Allow outbound HTTP for OS package mirror redirects"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
}

# 3. Amazon RDS Security Group
resource "aws_security_group" "rds" {
  name        = "${var.project_name}-rds-sg"
  description = "Allows PostgreSQL traffic strictly from the EC2 Security Group"
  vpc_id      = aws_vpc.main.id

  tags = {
    Name = "${var.project_name}-rds-sg"
  }
}

resource "aws_vpc_security_group_ingress_rule" "rds_from_ec2" {
  security_group_id            = aws_security_group.rds.id
  description                  = "Allow PostgreSQL ONLY from EC2 application instances"
  referenced_security_group_id = aws_security_group.ec2.id
  ip_protocol                  = "tcp"
  from_port                    = var.existing_rds_port
  to_port                      = var.existing_rds_port
}

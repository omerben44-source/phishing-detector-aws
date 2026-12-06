# ---------------------------------------------------------------------------
# Amazon RDS (PostgreSQL) in Private Subnets
# Supports two modes:
#   1. create_rds = true  (default): Terraform creates an encrypted db.t3.micro RDS instance.
#   2. create_rds = false : Connects EC2 instances to a pre-created RDS endpoint
#                           (saves ~5-8 minutes during live interview demos).
# ---------------------------------------------------------------------------

resource "random_password" "db_password" {
  count = var.create_rds && var.db_password == "" ? 1 : 0

  length      = 24
  special     = false
  min_upper   = 4
  min_lower   = 4
  min_numeric = 4
}

resource "aws_db_subnet_group" "rds" {
  count = var.create_rds ? 1 : 0

  name        = "${var.project_name}-rds-subnet-group"
  description = "Private subnets spanning 2 AZs for Amazon RDS"
  subnet_ids  = aws_subnet.private[*].id

  tags = {
    Name = "${var.project_name}-rds-subnet-group"
  }
}

resource "aws_db_instance" "postgres" {
  count = var.create_rds ? 1 : 0

  identifier        = "${var.project_name}-postgres"
  engine            = "postgres"
  engine_version    = var.db_engine_version
  instance_class    = var.db_instance_class
  allocated_storage = var.db_allocated_storage
  storage_type      = "gp3"
  storage_encrypted = true

  db_name  = var.db_name
  username = var.db_username
  password = local.effective_db_password

  db_subnet_group_name   = aws_db_subnet_group.rds[0].name
  vpc_security_group_ids = [aws_security_group.rds.id]

  # Security & Cost Controls ($100 AWS credit budget)
  publicly_accessible     = false
  multi_az                = false
  backup_retention_period = 0
  skip_final_snapshot     = true
  deletion_protection     = false
  apply_immediately       = true

  tags = {
    Name = "${var.project_name}-postgres"
  }
}

locals {
  effective_db_password = (
    var.db_password != ""
    ? var.db_password
    : (length(random_password.db_password) > 0 ? random_password.db_password[0].result : "")
  )

  db_host = (
    var.create_rds
    ? aws_db_instance.postgres[0].address
    : var.existing_rds_endpoint
  )

  db_port = (
    var.create_rds
    ? aws_db_instance.postgres[0].port
    : var.existing_rds_port
  )
}

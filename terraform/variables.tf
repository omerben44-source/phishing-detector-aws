# ---------------------------------------------------------------------------
# General Project Settings
# ---------------------------------------------------------------------------

variable "project_name" {
  description = "Resource name prefix used across all AWS resources."
  type        = string
  default     = "phishing-detector"
}

variable "environment" {
  description = "Deployment environment label (e.g., dev, demo, prod)."
  type        = string
  default     = "prod"
}

variable "aws_region" {
  description = "AWS region to deploy the infrastructure into."
  type        = string
  default     = "eu-north-1"
}

# ---------------------------------------------------------------------------
# Networking (VPC & Subnets across 2 Availability Zones)
# ---------------------------------------------------------------------------

variable "vpc_cidr" {
  description = "CIDR block for the custom VPC."
  type        = string
  default     = "10.20.0.0/16"
}

variable "public_subnet_cidrs" {
  description = "Two public subnet CIDRs (one per AZ) for ALB and EC2 instances."
  type        = list(string)
  default     = ["10.20.1.0/24", "10.20.2.0/24"]
}

variable "private_subnet_cidrs" {
  description = "Two private subnet CIDRs (one per AZ) strictly for Amazon RDS."
  type        = list(string)
  default     = ["10.20.11.0/24", "10.20.12.0/24"]
}

# ---------------------------------------------------------------------------
# Application & Compute
# ---------------------------------------------------------------------------

variable "app_port" {
  description = "Internal TCP port the FastAPI/Uvicorn application listens on."
  type        = number
  default     = 8000
}

variable "instance_type" {
  description = "EC2 instance type (keep t3.micro to protect the $100 AWS credit budget)."
  type        = string
  default     = "t3.micro"
}

variable "github_repo_url" {
  description = "Public GitHub repository URL cloned by EC2 instances during bootstrap."
  type        = string
  default     = "https://github.com/omerben44-source/phishing-detector-aws.git"
}

variable "github_branch" {
  description = "Git branch deployed on EC2 instances."
  type        = string
  default     = "main"
}

variable "enable_ssm" {
  description = "Optional: attach AmazonSSMManagedInstanceCore for keyless Session Manager debugging (no SSH port 22 needed)."
  type        = bool
  default     = false
}

# ---------------------------------------------------------------------------
# Amazon RDS Configuration (Terraform-managed OR Pre-created Endpoint)
# ---------------------------------------------------------------------------

variable "create_rds" {
  description = "Set true to provision Amazon RDS via Terraform, or false to connect to a pre-created RDS instance."
  type        = bool
  default     = true
}

variable "existing_rds_endpoint" {
  description = "Hostname of a pre-created RDS instance (used only when create_rds = false)."
  type        = string
  default     = ""
}

variable "existing_rds_port" {
  description = "Port of the PostgreSQL RDS instance."
  type        = number
  default     = 5432
}

variable "db_name" {
  description = "PostgreSQL database name."
  type        = string
  default     = "phishingdb"
}

variable "db_username" {
  description = "PostgreSQL master username."
  type        = string
  default     = "phishadmin"
}

variable "db_password" {
  description = "Optional PostgreSQL password. Leave empty when create_rds = true to auto-generate a secure random password."
  type        = string
  default     = ""
  sensitive   = true
}

variable "db_instance_class" {
  description = "RDS instance class (db.t3.micro is cost-effective and Free-Tier friendly)."
  type        = string
  default     = "db.t3.micro"
}

variable "db_allocated_storage" {
  description = "Allocated storage in GiB for RDS PostgreSQL."
  type        = number
  default     = 20
}

variable "db_engine_version" {
  description = "PostgreSQL major/minor engine version."
  type        = string
  default     = "16"
}

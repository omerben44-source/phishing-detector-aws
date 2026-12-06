# ---------------------------------------------------------------------------
# 2 EC2 Web Instances Across 2 Availability Zones (Amazon Linux 2023)
# Stateless app nodes bootstrapped automatically via user_data + systemd.
# ---------------------------------------------------------------------------

data "aws_ami" "al2023" {
  most_recent = true
  owners      = ["amazon"]

  filter {
    name   = "name"
    values = ["al2023-ami-2023.*-kernel-*-x86_64"]
  }

  filter {
    name   = "architecture"
    values = ["x86_64"]
  }

  filter {
    name   = "virtualization-type"
    values = ["hvm"]
  }
}

resource "aws_instance" "web" {
  count = 2

  ami                         = data.aws_ami.al2023.id
  instance_type               = var.instance_type
  subnet_id                   = aws_subnet.public[count.index].id
  vpc_security_group_ids      = [aws_security_group.ec2.id]
  iam_instance_profile        = aws_iam_instance_profile.ec2_profile.name
  associate_public_ip_address = true

  # Enforce IMDSv2 to mitigate SSRF credential-theft attacks
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = 20
    encrypted             = true
    delete_on_termination = true
  }

  user_data_replace_on_change = true
  user_data = templatefile("${path.module}/templates/user_data.sh.tftpl", {
    github_repo_url          = var.github_repo_url
    github_branch            = var.github_branch
    app_port                 = var.app_port
    db_host                  = local.db_host
    db_port                  = local.db_port
    db_name                  = var.db_name
    db_username              = var.db_username
    db_password              = local.effective_db_password
    app_log_group_name       = aws_cloudwatch_log_group.app.name
    bootstrap_log_group_name = aws_cloudwatch_log_group.bootstrap.name
  })

  depends_on = [
    aws_cloudwatch_log_group.app,
    aws_cloudwatch_log_group.bootstrap,
    aws_iam_role_policy_attachment.ec2_cloudwatch_attach,
  ]

  tags = {
    Name = "${var.project_name}-web-${count.index + 1}"
    AZ   = local.azs[count.index]
  }
}

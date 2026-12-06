# ---------------------------------------------------------------------------
# Least-Privilege IAM Role & Instance Profile for EC2 Instances
# Grants ONLY permissions required to push CloudWatch metrics and app logs.
# Zero static AWS access keys are ever stored on EC2 instances.
# ---------------------------------------------------------------------------

data "aws_iam_policy_document" "ec2_assume_role" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "ec2_role" {
  name               = "${var.project_name}-ec2-cw-role"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume_role.json
  description        = "Least-privilege role allowing Phishing Detector EC2 instances to publish CloudWatch metrics and logs."

  tags = {
    Name = "${var.project_name}-ec2-cw-role"
  }
}

data "aws_iam_policy_document" "ec2_cloudwatch_policy" {
  # 1. Publish host memory & disk metrics ONLY to our dedicated namespaces
  statement {
    sid       = "PublishCloudWatchAgentMetrics"
    effect    = "Allow"
    actions   = ["cloudwatch:PutMetricData"]
    resources = ["*"]

    condition {
      test     = "StringEquals"
      variable = "cloudwatch:namespace"
      values   = ["CWAgent", "PhishingDetector/EC2"]
    }
  }

  # 2. Stream application and system logs ONLY to this project's CloudWatch Log Groups
  statement {
    sid    = "PublishApplicationLogs"
    effect = "Allow"
    actions = [
      "logs:CreateLogGroup",
      "logs:CreateLogStream",
      "logs:PutLogEvents",
      "logs:DescribeLogStreams",
    ]
    resources = [
      "arn:aws:logs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:log-group:/${var.project_name}/*",
      "arn:aws:logs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:log-group:/${var.project_name}/*:log-stream:*",
    ]
  }

  # 3. Read-only EC2 metadata required by CloudWatch Agent for volume/tag dimensions
  statement {
    sid    = "ReadEC2MetadataForCloudWatchAgent"
    effect = "Allow"
    actions = [
      "ec2:DescribeVolumes",
      "ec2:DescribeTags",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "ec2_cloudwatch_policy" {
  name        = "${var.project_name}-ec2-cloudwatch-policy"
  description = "Least-privilege CloudWatch metrics and logs publishing policy for EC2."
  policy      = data.aws_iam_policy_document.ec2_cloudwatch_policy.json
}

resource "aws_iam_role_policy_attachment" "ec2_cloudwatch_attach" {
  role       = aws_iam_role.ec2_role.name
  policy_arn = aws_iam_policy.ec2_cloudwatch_policy.arn
}

# Optional: Enable AWS Systems Manager Session Manager for keyless debugging (off by default)
resource "aws_iam_role_policy_attachment" "ec2_ssm_attach" {
  count = var.enable_ssm ? 1 : 0

  role       = aws_iam_role.ec2_role.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "ec2_profile" {
  name = "${var.project_name}-ec2-instance-profile"
  role = aws_iam_role.ec2_role.name
}

# ---------------------------------------------------------------------------
# CloudWatch Observability: Log Groups, Dashboard, and Core Health Alarms
# Covers all 5 monitoring pillars:
#   1. EC2 health (StatusCheckFailed) & ALB Target Group Healthy/UnHealthy hosts
#   2. EC2 CPU utilization + CloudWatch Agent memory & disk usage
#   3. ALB total request volume (RequestCount) & target response time
#   4. HTTP success vs. failure rates (2XX, 4XX, 5XX, ELB 5XX)
#   5. Centralized JSON application logs streamed to CloudWatch Logs
# ---------------------------------------------------------------------------

resource "aws_cloudwatch_log_group" "app" {
  name              = "/${var.project_name}/app"
  retention_in_days = 7

  tags = {
    Name = "${var.project_name}-app-logs"
  }
}

resource "aws_cloudwatch_log_group" "bootstrap" {
  name              = "/${var.project_name}/bootstrap"
  retention_in_days = 7

  tags = {
    Name = "${var.project_name}-bootstrap-logs"
  }
}

# Proactive Alarms (Free Tier includes up to 10 standard CloudWatch alarms)
resource "aws_cloudwatch_metric_alarm" "unhealthy_targets" {
  alarm_name          = "${var.project_name}-unhealthy-targets"
  alarm_description   = "Triggers when one or more EC2 instances fail ALB /health checks."
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 2
  metric_name         = "UnHealthyHostCount"
  namespace           = "AWS/ApplicationELB"
  period              = 60
  statistic           = "Maximum"
  threshold           = 1
  treat_missing_data  = "notBreaching"

  dimensions = {
    TargetGroup  = aws_lb_target_group.app.arn_suffix
    LoadBalancer = aws_lb.app.arn_suffix
  }
}

resource "aws_cloudwatch_metric_alarm" "alb_5xx_errors" {
  alarm_name          = "${var.project_name}-alb-5xx-spike"
  alarm_description   = "Triggers when backend targets return 5XX errors."
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "HTTPCode_Target_5XX_Count"
  namespace           = "AWS/ApplicationELB"
  period              = 60
  statistic           = "Sum"
  threshold           = 5
  treat_missing_data  = "notBreaching"

  dimensions = {
    TargetGroup  = aws_lb_target_group.app.arn_suffix
    LoadBalancer = aws_lb.app.arn_suffix
  }
}

locals {
  ec2_id_1 = aws_instance.web[0].id
  ec2_id_2 = aws_instance.web[1].id

  dashboard_widgets = concat(
    [
      # Row 1: Health & Availability
      {
        type   = "metric"
        x      = 0
        y      = 0
        width  = 12
        height = 6
        properties = {
          title  = "Target Group Health (Healthy vs UnHealthy Hosts)"
          region = var.aws_region
          view   = "timeSeries"
          period = 60
          stat   = "Average"
          yAxis  = { left = { min = 0, max = 3 } }
          metrics = [
            ["AWS/ApplicationELB", "HealthyHostCount", "TargetGroup", aws_lb_target_group.app.arn_suffix, "LoadBalancer", aws_lb.app.arn_suffix, { color = "#2ca02c", label = "Healthy Hosts" }],
            ["AWS/ApplicationELB", "UnHealthyHostCount", "TargetGroup", aws_lb_target_group.app.arn_suffix, "LoadBalancer", aws_lb.app.arn_suffix, { color = "#d62728", label = "UnHealthy Hosts" }]
          ]
        }
      },
      {
        type   = "metric"
        x      = 12
        y      = 0
        width  = 12
        height = 6
        properties = {
          title  = "EC2 Instance Health (StatusCheckFailed)"
          region = var.aws_region
          view   = "timeSeries"
          period = 60
          stat   = "Maximum"
          yAxis  = { left = { min = 0, max = 2 } }
          metrics = [
            ["AWS/EC2", "StatusCheckFailed", "InstanceId", local.ec2_id_1, { label = "web-1 StatusCheckFailed" }],
            ["AWS/EC2", "StatusCheckFailed", "InstanceId", local.ec2_id_2, { label = "web-2 StatusCheckFailed" }]
          ]
        }
      },

      # Row 2: Compute & System Resources
      {
        type   = "metric"
        x      = 0
        y      = 6
        width  = 12
        height = 6
        properties = {
          title  = "EC2 CPU Utilization (%)"
          region = var.aws_region
          view   = "timeSeries"
          period = 60
          stat   = "Average"
          yAxis  = { left = { min = 0, max = 100 } }
          metrics = [
            ["AWS/EC2", "CPUUtilization", "InstanceId", local.ec2_id_1, { label = "web-1 CPU %" }],
            ["AWS/EC2", "CPUUtilization", "InstanceId", local.ec2_id_2, { label = "web-2 CPU %" }]
          ]
        }
      },
      {
        type   = "metric"
        x      = 12
        y      = 6
        width  = 12
        height = 6
        properties = {
          title  = "EC2 Memory & Disk Utilization % (CloudWatch Agent)"
          region = var.aws_region
          view   = "timeSeries"
          period = 60
          stat   = "Average"
          yAxis  = { left = { min = 0, max = 100 } }
          metrics = [
            ["PhishingDetector/EC2", "mem_used_percent", "InstanceId", local.ec2_id_1, { label = "web-1 Memory %" }],
            ["PhishingDetector/EC2", "mem_used_percent", "InstanceId", local.ec2_id_2, { label = "web-2 Memory %" }],
            [{ expression = "SEARCH('{PhishingDetector/EC2,InstanceId,fstype,path} MetricName=\"disk_used_percent\" path=\"/\"', 'Average', 60)", id = "disk_search", label = "Disk / %" }]
          ]
        }
      },

      # Row 3: ALB Traffic Volume & Success/Failure Rates
      {
        type   = "metric"
        x      = 0
        y      = 12
        width  = 12
        height = 6
        properties = {
          title  = "ALB Total Request Volume & Latency"
          region = var.aws_region
          view   = "timeSeries"
          period = 60
          metrics = [
            ["AWS/ApplicationELB", "RequestCount", "LoadBalancer", aws_lb.app.arn_suffix, { stat = "Sum", label = "Total Requests", yAxis = "left" }],
            ["AWS/ApplicationELB", "TargetResponseTime", "LoadBalancer", aws_lb.app.arn_suffix, { stat = "Average", label = "Avg Response Time (s)", yAxis = "right" }]
          ]
        }
      },
      {
        type   = "metric"
        x      = 12
        y      = 12
        width  = 12
        height = 6
        properties = {
          title  = "Request Success vs Failure Rates (2XX / 4XX / 5XX)"
          region = var.aws_region
          view   = "timeSeries"
          period = 60
          stat   = "Sum"
          metrics = [
            ["AWS/ApplicationELB", "HTTPCode_Target_2XX_Count", "TargetGroup", aws_lb_target_group.app.arn_suffix, "LoadBalancer", aws_lb.app.arn_suffix, { color = "#2ca02c", label = "Target 2XX (Success)" }],
            ["AWS/ApplicationELB", "HTTPCode_Target_4XX_Count", "TargetGroup", aws_lb_target_group.app.arn_suffix, "LoadBalancer", aws_lb.app.arn_suffix, { color = "#ff7f0e", label = "Target 4XX (Client Error)" }],
            ["AWS/ApplicationELB", "HTTPCode_Target_5XX_Count", "TargetGroup", aws_lb_target_group.app.arn_suffix, "LoadBalancer", aws_lb.app.arn_suffix, { color = "#d62728", label = "Target 5XX (App Error)" }],
            ["AWS/ApplicationELB", "HTTPCode_ELB_5XX_Count", "LoadBalancer", aws_lb.app.arn_suffix, { color = "#9467bd", label = "ELB 5XX (Gateway Error)" }]
          ]
        }
      },

      # Row 4: Centralized Application Logs (Logs Insights)
      {
        type   = "log"
        x      = 0
        y      = 18
        width  = 24
        height = 6
        properties = {
          title  = "Recent Application Logs (CloudWatch Logs Insights)"
          region = var.aws_region
          query  = "SOURCE '${aws_cloudwatch_log_group.app.name}' | fields @timestamp, level, instance, method, path, status_code, duration_ms, verdict, risk_score, message | sort @timestamp desc | limit 25"
        }
      }
    ],
    # Optional Row 5: RDS Telemetry when Terraform manages the RDS instance
    var.create_rds ? [
      {
        type   = "metric"
        x      = 0
        y      = 24
        width  = 24
        height = 6
        properties = {
          title  = "Amazon RDS PostgreSQL Health (CPU & Connections)"
          region = var.aws_region
          view   = "timeSeries"
          period = 60
          stat   = "Average"
          metrics = [
            ["AWS/RDS", "CPUUtilization", "DBInstanceIdentifier", aws_db_instance.postgres[0].identifier, { label = "RDS CPU %", yAxis = "left" }],
            ["AWS/RDS", "DatabaseConnections", "DBInstanceIdentifier", aws_db_instance.postgres[0].identifier, { label = "Active Connections", yAxis = "right" }]
          ]
        }
      }
    ] : []
  )
}

resource "aws_cloudwatch_dashboard" "main" {
  dashboard_name = "${var.project_name}-observability"
  dashboard_body = jsonencode({
    widgets = local.dashboard_widgets
  })
}

# Email Phishing Detector — AWS High Availability & CloudWatch Observability

A stateless, cloud-native **Email Phishing Detector** web application and CLI tool deployed on **AWS** with **Terraform** and full **Amazon CloudWatch** observability.

Built for the **Cloud Monitoring Engineer — Home Assignment** with strict attention to **High Availability, Least-Privilege Permissions, Defense-in-Depth Security, Reliability, and Cost Control** (staying well within a \$100 AWS credit budget).

---

## Architecture Overview

```mermaid
flowchart TB
    User["User / Browser / API Client"] -->|HTTP :80| ALB["Application Load Balancer<br/>(Public Subnets • 2 AZs)<br/>SG: alb-sg"]

    subgraph VPC["Custom VPC (10.20.0.0/16) — 2 Availability Zones (eu-north-1a, eu-north-1b)"]
        subgraph PubA["Public Subnet A (10.20.1.0/24)"]
            EC2A["EC2 web-1 (t3.micro • AL2023)<br/>FastAPI + Uvicorn (systemd)<br/>CloudWatch Agent • IMDSv2<br/>SG: ec2-sg"]
        end

        subgraph PubB["Public Subnet B (10.20.2.0/24)"]
            EC2B["EC2 web-2 (t3.micro • AL2023)<br/>FastAPI + Uvicorn (systemd)<br/>CloudWatch Agent • IMDSv2<br/>SG: ec2-sg"]
        end

        subgraph Priv["Private Subnets A & B (10.20.11.0/24, 10.20.12.0/24)"]
            RDS[("Amazon RDS PostgreSQL 16<br/>db.t3.micro • Encrypted gp3<br/>publicly_accessible = false<br/>SG: rds-sg")]
        end
    end

    ALB -->|HTTP :8000 & /health| EC2A
    ALB -->|HTTP :8000 & /health| EC2B
    EC2A -->|TCP :5432| RDS
    EC2B -->|TCP :5432| RDS

    EC2A -.->|IAM Instance Profile<br/>Metrics + JSON Logs| CW["Amazon CloudWatch<br/>Dashboard • Log Groups • Alarms"]
    EC2B -.->|IAM Instance Profile<br/>Metrics + JSON Logs| CW
    ALB -.->|RequestCount, 2XX/4XX/5XX,<br/>HealthyHostCount| CW
    RDS -.->|CPU, Connections| CW
```

### Key Architectural & Security Decisions

| Pillar | Design Choice | Why |
| :--- | :--- | :--- |
| **High Availability** | 2× `t3.micro` EC2 across 2 AZs behind an ALB + shared RDS | Stateless app nodes; ALB routes traffic around any unhealthy instance within ~45s via `GET /health`. |
| **Network Isolation** | 3-tier chained Security Groups (`alb-sg` → `ec2-sg` → `rds-sg`) | Zero direct internet access to EC2 (port 22 SSH closed) and RDS in private subnets (`publicly_accessible = false`). |
| **Least-Privilege IAM** | EC2 IAM Instance Profile scoped by `cloudwatch:namespace` & log-group ARN | Zero hardcoded AWS credentials; short-lived credentials enforced via **IMDSv2** (`http_tokens = "required"`). |
| **Runtime Hardening** | Non-root `phishapp` systemd user + `chmod 600 /etc/phishing-detector.env` | Protects database connection string; `Restart=always` self-heals crashed worker processes. |
| **Cost Control (\$100 Cap)** | `t3.micro`, `db.t3.micro`, 7-day log retention, **no NAT Gateway** | Eliminates ~\$32/month NAT Gateway idle cost while SG chaining locks down EC2 inbound & egress traffic. |
| **Demo Speed Option** | `create_rds` Terraform variable (`true` by default, `false` for pre-created RDS) | Supports full IaC provisioning OR instant attachment to a pre-created RDS instance during timed demos. |

---

## Part 1: Email Phishing Detector

### Supported Indicators & Weighted Risk Scoring (`0–100`)

1. **Suspicious Links**
   - Raw IPv4/IPv6 addresses in URLs (`http://185.220.101.44/...`)
   - Uncommon / high-risk TLDs (`.xyz`, `.top`, `.tk`, `.ru`, `.click`, `.zip`, etc.)
   - URL shorteners (`bit.ly`, `tinyurl.com`, `t.co`, `rb.gy`, etc.)
   - Unencrypted `http://` links
   - Obfuscated URLs (`@` userinfo trick, punycode `xn--`, excessive subdomains)
   - HTML `<a href="...">` visible anchor-text vs. destination domain mismatches
2. **Spoofed Sender**
   - Brand display-name vs. sender domain mismatches (e.g., `PayPal Security <alerts@paypa1-verify.xyz>`)
   - Embedded spoofed email addresses inside display names
   - **Typosquatting / lookalike domain detection** combining exact **Levenshtein edit distance** and **homoglyph normalization** (`0→o`, `1→l`, `rn→m`, `vv→w`)
   - `Reply-To` domain mismatches
3. **Suspicious Wording**
   - Categorized detection across **urgency**, **fear/account threats**, **credential harvesting**, and **financial lures** (capped at 30 points to minimize false positives)
4. **Attachment Analysis**
   - Parses both RFC 5322 MIME attachment headers and plain-text attachment references
   - Flags **double extensions** (e.g., `Overdue_Invoice_88412.pdf.exe`), dangerous executables/scripts (`.exe`, `.scr`, `.js`, `.vbs`, `.bat`, `.ps1`, `.iso`), and macro/archive payloads
5. **Verdict Thresholds**
   - **Low Risk (`0–29`):** Likely Legitimate
   - **Medium Risk (`30–59`):** Suspicious — Review Carefully
   - **High Risk (`60–100`):** Likely Phishing Attempt
6. **Shared Scan History & Health Endpoint**
   - SQLAlchemy ORM (`DATABASE_URL`) switches seamlessly between local SQLite and Amazon RDS PostgreSQL with zero code changes.
   - `GET /health` runs `SELECT 1` against the active database and returns HTTP `200 OK` (or `503` if DB connectivity fails).

---

## Repository Structure

```text
phishing-detector-aws/
├── app/
│   ├── detector.py           # Pure-Python phishing detection engine
│   ├── cli.py                # CLI email scanner script
│   ├── database.py           # SQLAlchemy ORM abstraction (SQLite / RDS PostgreSQL)
│   ├── main.py               # FastAPI backend, JSON logging middleware, /health & /api/*
│   └── static/               # Responsive web UI (index.html, styles.css, app.js)
├── samples/                  # Legitimate & phishing .eml / .txt sample test emails
├── tests/
│   ├── test_detector.py      # Detection engine & Levenshtein unit tests (12 tests)
│   └── test_api.py           # FastAPI & DB integration tests (7 tests)
├── terraform/
│   ├── providers.tf          # Terraform, AWS & Random providers + default tags
│   ├── variables.tf          # Configurable region, instance sizes, RDS mode
│   ├── vpc.tf                # 2-AZ custom VPC, public/private subnets, route tables
│   ├── security.tf           # Strict 3-tier SG chaining (ingress + egress)
│   ├── iam.tf                # Least-privilege EC2 IAM role & Instance Profile
│   ├── rds.tf                # Private encrypted PostgreSQL RDS (+ pre-created toggle)
│   ├── alb.tf                # Application Load Balancer, Target Group, Listener
│   ├── ec2.tf                # 2× AL2023 EC2 instances (IMDSv2, gp3 encrypted)
│   ├── monitoring.tf         # CloudWatch Log Groups, Alarms & Observability Dashboard
│   ├── outputs.tf            # ALB URL, EC2 IDs, RDS endpoint, CloudWatch Dashboard URL
│   ├── terraform.tfvars.example
│   └── templates/
│       └── user_data.sh.tftpl # Automated EC2 + systemd + CloudWatch Agent bootstrap
├── docs/screenshots/         # Live deployment & CloudWatch observability evidence
├── requirements.txt
├── .env.example
└── .gitignore
```

---

## Local Setup & Verification

### 1. Install Dependencies & Run Automated Tests

```powershell
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt

# Run all 19 unit & API integration tests
.\.venv\Scripts\pytest -v
```

### 2. Run the CLI Scanner Script

```powershell
python -m app.cli samples/legitimate_work_email.txt
python -m app.cli samples/phishing_paypal_spoof.eml
python -m app.cli samples/phishing_invoice_malware.eml --json
```

### 3. Run the Web Application Locally (SQLite)

```powershell
.\.venv\Scripts\uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Open **http://127.0.0.1:8000** in your browser to upload `.eml`/`.txt` files, paste raw email text, and inspect persisted scan history.

---

## AWS Deployment with Terraform

### Prerequisites

- AWS CLI v2 authenticated (`aws sts get-caller-identity`)
- Terraform `>= 1.5.0`
- Set `aws_region` to your AWS account's active region (default `eu-north-1`)

### Option A: Full Terraform Deployment (Including RDS)

```powershell
cd terraform
terraform init
terraform fmt -check
terraform validate
terraform plan
terraform apply
```

> Provisioning takes ~6 minutes (mostly Amazon RDS initialization), followed by ~90 seconds for EC2 `user_data` bootstrap before both targets turn `healthy`.

### Option B: Fast Live Demo Using a Pre-Created RDS Instance

Create a `terraform/terraform.tfvars` file (gitignored) or pass `-var` flags:

```hcl
create_rds            = false
existing_rds_endpoint = "your-rds-endpoint.eu-north-1.rds.amazonaws.com"
db_name               = "phishingdb"
db_username           = "phishadmin"
```

Pass the database password strictly via environment variable (never commit secrets):

```powershell
$env:TF_VAR_db_password = "YOUR_SECURE_DB_PASSWORD"
terraform apply
```

### Clean Up All AWS Resources (Protect Your \$100 Credit Limit)

```powershell
cd terraform
terraform destroy
```

Verify zero billable resources remain:

```powershell
aws ec2 describe-instances --filters "Name=tag:Project,Values=phishing-detector" "Name=instance-state-name,Values=running,pending"
aws rds describe-db-instances --query "DBInstances[?DBInstanceIdentifier=='phishing-detector-postgres']"
aws elbv2 describe-load-balancers --query "LoadBalancers[?LoadBalancerName=='phishing-detector-alb']"
```

---

## Monitoring & Observability Guide (CloudWatch)

Terraform provisions the **`phishing-detector-observability`** CloudWatch Dashboard, 2 Log Groups (7-day retention), and 2 Metric Alarms:

| Monitoring Question | CloudWatch Source & Metrics |
| :--- | :--- |
| **Are EC2 instances healthy?** | `AWS/EC2` `StatusCheckFailed` + `AWS/ApplicationELB` `HealthyHostCount` / `UnHealthyHostCount` (+ Alarm `phishing-detector-unhealthy-targets`) |
| **How much CPU & system resources are they using?** | `AWS/EC2` `CPUUtilization` + CloudWatch Agent `PhishingDetector/EC2` `mem_used_percent` and `disk_used_percent` (`/`) |
| **How many requests reach the Load Balancer?** | `AWS/ApplicationELB` `RequestCount` (Sum) and `TargetResponseTime` (Average) |
| **Are requests succeeding or failing?** | `AWS/ApplicationELB` `HTTPCode_Target_2XX_Count`, `HTTPCode_Target_4XX_Count`, `HTTPCode_Target_5XX_Count`, `HTTPCode_ELB_5XX_Count` (+ Alarm `phishing-detector-alb-5xx-spike`) |
| **Where are application logs viewed?** | CloudWatch Log Groups `/phishing-detector/app` (structured JSON HTTP & scan logs) and `/phishing-detector/bootstrap` (instance startup logs) |

### Useful CloudWatch Logs Insights Queries

**Inspect all 4XX/5XX errors across both EC2 instances:**
```sql
fields @timestamp, instance, method, path, status_code, duration_ms, message
| filter status_code >= 400
| sort @timestamp desc
| limit 50
```

**Verify ALB request distribution across Availability Zones:**
```sql
filter message = "HTTP request processed"
| stats count() as requests, avg(duration_ms) as avg_ms by instance
```

**Track high-risk phishing detections:**
```sql
filter message = "Email scan completed"
| stats count() as scans by verdict
```

---

## Live Verification Evidence

### 1. Live Web Application Behind ALB (Multi-AZ EC2 + Shared RDS PostgreSQL)

![Live Email Phishing Detector Web UI](docs/screenshots/live-app-ui.png)

### 2. CloudWatch — Target Group Health & EC2 Compute / Memory Resources

![CloudWatch Target Group Health and EC2 Resources](docs/screenshots/cw-health-and-resources.png)

### 3. CloudWatch — ALB Request Volume & 2XX / 4XX / 5XX Rates

![CloudWatch ALB Traffic and HTTP Status Rates](docs/screenshots/cw-alb-traffic-and-status.png)

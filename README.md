# Cloud Security Auditor

An automated security auditing tool that scans AWS infrastructure for common security violations and compliance issues. The tool checks for public SSH openings in EC2 Security Groups, public S3 buckets, and IAM users without Multi-Factor Authentication (MFA). It supports running as a standalone AWS Lambda function, running locally via a CLI against live AWS accounts, or simulating scans in a dry-run mode.

## Features

- **EC2 Security Group Scanner**: Detects rules allowing public SSH access (port 22 open to `0.0.0.0/0`).
- **S3 Bucket Compliance Scanner**: Checks for missing or incomplete Public Access Block configurations.
- **IAM User MFA Auditor**: Flags IAM users that do not have Multi-Factor Authentication (MFA) enabled.
- **Rich Visual Reporting**: Generates high-fidelity, interactive HTML dashboards with glassmorphism styling and status filtering, alongside standard console text and JSON exports.
- **AWS Lambda Native**: Fully compatible with AWS Lambda execution environments, supporting AWS SNS alerts for automated notifications.

---

## Directory Structure

```text
cloud-security-auditor/
├── src/
│   ├── auditor.py              # Core reusable security scanning logic
│   ├── lambda_function.py      # AWS Lambda entrypoint handler
│   ├── cli.py                  # CLI execution interface (supports dry-run / live / HTML reports)
│   └── templates/
│       └── report_template.html # Responsive HTML report dashboard template
├── tests/
│   └── test_auditor.py         # Mock-based unit test suite (pytest)
├── requirements.txt            # Python dependencies
└── README.md                   # Setup and usage guide (this file)
```

---

## Setup & Installation

1. **Clone or Navigate to the Directory**:
   ```bash
   cd /Users/saar/cloud-security-auditor
   ```

2. **Create and Activate a Virtual Environment** (recommended):
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   ```

3. **Install Dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

---

## Running the CLI

The command-line interface (`src/cli.py`) allows you to run scans locally. By default, it runs in **dry-run (simulation) mode**, allowing you to preview reports immediately without setting up AWS credentials.

### Command Options

```text
usage: cli.py [-h] [--live | --dry-run] [--profile PROFILE] [--region REGION]
              [--format {text,json,html}] [--output OUTPUT]

options:
  -h, --help            show this help message and exit
  --live, -l            Run security audit against active AWS account credentials
  --dry-run, -d         Run security audit in simulation mode with mock data (default)
  --profile PROFILE, -p PROFILE
                        AWS Profile name to use when running in live mode
  --region REGION, -r REGION
                        AWS Region name to use when running in live mode
  --format {text,json,html}, -f {text,json,html}
                        Output format (text, json, or html)
  --output OUTPUT, -o OUTPUT
                        Output file path (saves report to file instead of stdout)
```

### Examples

#### 1. Generate a Beautiful HTML Dashboard (Dry-run Simulation)
```bash
python src/cli.py --format html --output report.html
```
Double-click the generated `report.html` file to view the responsive glassmorphism dashboard in your browser.

#### 2. Run Audit Against Live AWS Credentials
Ensure you have configured your AWS credentials (e.g., via `aws configure` or environment variables).
```bash
python src/cli.py --live --format html --output live_report.html
```

#### 3. Run Live Scan with a Specific Profile and Region
```bash
python src/cli.py --live --profile my-aws-profile --region us-west-2 --format text
```

#### 4. Save Audit Report as JSON
```bash
python src/cli.py --format json --output audit_results.json
```

---

## Running Unit Tests

We use `pytest` for mock-based unit tests. They simulate different AWS responses, exception paths, and check compliance logic without connecting to any live AWS resources.

Run the test suite:
```bash
pytest -v
```

---

## Deploying to AWS Lambda

To deploy this security auditor as a daily scheduled AWS Lambda function:

1. **Prepare the Package**:
   Zip both `src/lambda_function.py` and `src/auditor.py` together at the **root level** of your zip archive (do not include the `src/` folder prefix in the zip path):
   ```bash
   cd src
   zip -r ../lambda_function.zip lambda_function.py auditor.py
   ```

2. **Create the Lambda Function**:
   - Create a Python 3.9+ Lambda function in the AWS console.
   - Upload the `lambda_function.zip` package.
   - Set the handler to `lambda_function.lambda_handler`.

3. **Configure Permissions**:
   Attach an IAM execution role to the Lambda function containing the following read permissions:
   - `ec2:DescribeSecurityGroups`
   - `s3:ListAllMyBuckets`
   - `s3:GetBucketPublicAccessBlock`
   - `iam:ListUsers`
   - `iam:ListMFADevices`
   - `sns:Publish` (Optional, required if sending alerts)

4. **Environment Variables**:
   If you wish to trigger notifications when compliance violations are discovered, configure:
   - Key: `SNS_TOPIC_ARN`
   - Value: The ARN of your AWS SNS Topic (e.g., `arn:aws:sns:us-east-1:123456789012:MySecurityAlertsTopic`)

5. **Schedule**:
   Use Amazon EventBridge (CloudWatch Events) to schedule the function to run periodically (e.g., every 24 hours).

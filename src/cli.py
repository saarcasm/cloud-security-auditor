import os
import sys
import json
import argparse
from datetime import datetime
import boto3
from jinja2 import Environment, FileSystemLoader

try:
    from auditor import run_audit_suite
except ImportError:
    from src.auditor import run_audit_suite

# Mock Boto3 Client for Dry-Run Simulation
class MockEC2Client:
    def describe_security_groups(self):
        return {
            'SecurityGroups': [
                {
                    'GroupId': 'sg-01a2b3c4d5e6f7g8h',
                    'GroupName': 'default-vpc-sg',
                    'IpPermissions': [
                        {
                            'FromPort': 80,
                            'ToPort': 80,
                            'IpProtocol': 'tcp',
                            'IpRanges': [{'CidrIp': '0.0.0.0/0'}]
                        }
                    ]
                },
                {
                    'GroupId': 'sg-09z8y7x6w5v4u3t2s',
                    'GroupName': 'launch-wizard-ssh-open',
                    'IpPermissions': [
                        {
                            'FromPort': 22,
                            'ToPort': 22,
                            'IpProtocol': 'tcp',
                            'IpRanges': [
                                {'CidrIp': '192.168.1.50/32', 'Description': 'Home IP'},
                                {'CidrIp': '0.0.0.0/0', 'Description': 'Anywhere'}
                            ]
                        }
                    ]
                }
            ]
        }

class MockS3Client:
    class MockExceptions:
        class ClientError(Exception):
            def __init__(self, response):
                self.response = response
                super().__init__(response.get('Error', {}).get('Message', 'Client Error'))

    def __init__(self):
        self.exceptions = self.MockExceptions()

    def list_buckets(self):
        return {
            'Buckets': [
                {'Name': 'prod-database-backups-secure'},
                {'Name': 'public-web-assets-warning'},
                {'Name': 'legacy-unconfigured-bucket'}
            ]
        }

    def get_public_access_block(self, Bucket):
        if Bucket == 'prod-database-backups-secure':
            return {
                'PublicAccessBlockConfiguration': {
                    'BlockPublicAcls': True,
                    'IgnorePublicAcls': True,
                    'BlockPublicPolicy': True,
                    'RestrictPublicBuckets': True
                }
            }
        elif Bucket == 'public-web-assets-warning':
            return {
                'PublicAccessBlockConfiguration': {
                    'BlockPublicAcls': True,
                    'IgnorePublicAcls': False,
                    'BlockPublicPolicy': True,
                    'RestrictPublicBuckets': False
                }
            }
        elif Bucket == 'legacy-unconfigured-bucket':
            # Raise NoSuchPublicAccessBlockConfiguration ClientError
            raise self.exceptions.ClientError({
                'Error': {
                    'Code': 'NoSuchPublicAccessBlockConfiguration',
                    'Message': 'The public access block configuration was not found'
                }
            })
        else:
            raise Exception("Generic S3 Access Denied Error")

class MockIAMClient:
    def list_users(self):
        return {
            'Users': [
                {'UserName': 'admin-saar'},
                {'UserName': 'contractor-dev-temp'},
                {'UserName': 'automated-ci-cd-bot'}
            ]
        }

    def list_mfa_devices(self, UserName):
        if UserName == 'admin-saar':
            return {
                'MFADevices': [
                    {
                        'UserName': 'admin-saar',
                        'SerialNumber': 'arn:aws:iam::123456789012:mfa/admin-saar',
                        'EnableDate': datetime.now()
                    }
                ]
            }
        elif UserName == 'automated-ci-cd-bot':
            # Simulate exception or no MFA. Actually, CI/CD bots might not have MFA.
            return {'MFADevices': []}
        else:
            # contractor-dev-temp has no MFA
            return {'MFADevices': []}


def render_html_report(findings, output_path):
    """
    Renders findings using the Jinja2 template into a beautiful HTML report.
    """
    total_scanned = len(findings)
    compliant_count = sum(1 for f in findings if f['status'] == 'PASS')
    violations_count = sum(1 for f in findings if f['status'] in ('FAIL', 'ERROR'))
    
    compliance_rate = 100
    violation_rate = 0
    if total_scanned > 0:
        compliance_rate = round((compliant_count / total_scanned) * 100)
        violation_rate = round((violations_count / total_scanned) * 100)

    # Determine template directory
    script_dir = os.path.dirname(os.path.abspath(__file__))
    templates_dir = os.path.join(script_dir, 'templates')
    
    try:
        env = Environment(loader=FileSystemLoader(templates_dir))
        template = env.get_template('report_template.html')
    except Exception as e:
        print(f"Error loading Jinja2 environment from {templates_dir}: {e}")
        print("Attempting to search standard relative paths...")
        try:
            env = Environment(loader=FileSystemLoader('src/templates'))
            template = env.get_template('report_template.html')
        except Exception as ex:
            print(f"Failed to load HTML template: {ex}")
            sys.exit(1)

    html_content = template.render(
        findings=findings,
        total_scanned=total_scanned,
        compliant_count=compliant_count,
        violations_count=violations_count,
        compliance_rate=compliance_rate,
        violation_rate=violation_rate,
        timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    )

    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(html_content)
    print(f"Success! Beautiful HTML report generated at: {output_path}")


def print_text_report(findings):
    """
    Prints a clean, human-readable text report to standard output.
    """
    print("\n" + "="*80)
    print("                    CLOUD SECURITY AUDITOR - COMPLIANCE REPORT")
    print("="*80)
    print(f"Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("-"*80)
    
    violations = [f for f in findings if f['status'] in ('FAIL', 'ERROR')]
    compliant = [f for f in findings if f['status'] == 'PASS']
    
    if violations:
        print(f"\n[!] VIOLATIONS DETECTED ({len(violations)}):")
        for v in violations:
            status_symbol = "✖" if v['status'] == 'FAIL' else "⚠"
            print(f"  {status_symbol} [{v['level']}] {v['resource_type']} '{v['resource_id']}': {v['message']}")
    else:
        print("\n[✔] Zero infrastructure violations found. Environment is compliant.")

    if compliant:
        print(f"\n[✔] COMPLIANT RESOURCES ({len(compliant)}):")
        for c in compliant:
            print(f"  ✔ [PASS] {c['resource_type']} '{c['resource_id']}'")

    print("\n" + "="*80)
    print(f"SUMMARY: {len(compliant)}/{len(findings)} Passed | {len(violations)} Violations found")
    print("="*80 + "\n")


def main():
    parser = argparse.ArgumentParser(description="Cloud Security Auditor CLI Tool")
    group = parser.add_mutually_exclusive_group(required=False)
    group.add_argument('--live', '-l', action='store_true', help="Run security audit against active AWS account credentials")
    group.add_argument('--dry-run', '-d', action='store_true', default=True, help="Run security audit in simulation mode with mock data (default)")
    
    parser.add_argument('--profile', '-p', type=str, help="AWS Profile name to use when running in live mode")
    parser.add_argument('--region', '-r', type=str, help="AWS Region name to use when running in live mode")
    parser.add_argument('--format', '-f', type=str, choices=['text', 'json', 'html'], default='text', help="Output format (text, json, or html)")
    parser.add_argument('--output', '-o', type=str, help="Output file path (saves report to file instead of stdout)")

    args = parser.parse_args()

    # Determine clients based on run mode
    # If the user explicitly provided live or disabled dry-run
    # Wait, the argparse group has default=True for dry-run if mutually exclusive is not required.
    # To properly handle: if '--live' is in sys.argv or '-l' in sys.argv, we do live mode.
    # Otherwise we run dry-run by default.
    is_live = False
    if args.live:
        is_live = True
    elif '--live' in sys.argv or '-l' in sys.argv:
        is_live = True
    else:
        # Check if dry-run was requested or default
        is_live = False

    if is_live:
        print(f"Initializing live audit session (Region: {args.region or 'Default'}, Profile: {args.profile or 'Default'})...")
        try:
            # Set up session
            session = boto3.Session(profile_name=args.profile, region_name=args.region)
            ec2_client = session.client('ec2')
            s3_client = session.client('s3')
            iam_client = session.client('iam')
        except Exception as e:
            print(f"Error initializing AWS Session: {e}")
            print("Please ensure your AWS credentials and profiles are configured correctly.")
            sys.exit(1)
    else:
        print("Running in DRY-RUN (Simulation) Mode with mock infrastructure...")
        ec2_client = MockEC2Client()
        s3_client = MockS3Client()
        iam_client = MockIAMClient()

    # Run audit suite
    findings = run_audit_suite(ec2_client, s3_client, iam_client)

    # Format and Output Results
    if args.format == 'json':
        formatted_json = json.dumps(findings, indent=2, default=str)
        if args.output:
            with open(args.output, 'w', encoding='utf-8') as f:
                f.write(formatted_json)
            print(f"JSON report saved to {args.output}")
        else:
            print(formatted_json)
            
    elif args.format == 'html':
        output_file = args.output or "security_audit_report.html"
        render_html_report(findings, output_file)
        
    else: # Text format
        if args.output:
            # Redirect stdout to file temporarily
            original_stdout = sys.stdout
            try:
                with open(args.output, 'w', encoding='utf-8') as f:
                    sys.stdout = f
                    print_text_report(findings)
                sys.stdout = original_stdout
                print(f"Text report saved to {args.output}")
            except Exception as e:
                sys.stdout = original_stdout
                print(f"Error saving text report: {e}")
        else:
            print_text_report(findings)


if __name__ == "__main__":
    main()

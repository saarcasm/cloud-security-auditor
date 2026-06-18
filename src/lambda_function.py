import os
import boto3

try:
    from auditor import run_audit_suite
except ImportError:
    try:
        from src.auditor import run_audit_suite
    except ImportError:
        import sys
        sys.path.append(os.path.dirname(os.path.abspath(__file__)))
        from auditor import run_audit_suite

# Initialize AWS clients
ec2 = boto3.client('ec2')
s3 = boto3.client('s3')
iam = boto3.client('iam')
sns = boto3.client('sns')

SNS_TOPIC_ARN = os.environ.get('SNS_TOPIC_ARN')

def lambda_handler(event, context):
    """
    AWS Lambda entrypoint for the Cloud Security Auditor.
    Runs the audit checks, prints violations to logs, publishes to SNS (if configured),
    and returns compliant or violation status.
    """
    # Execute the modular scanner logic
    all_findings = run_audit_suite(ec2, s3, iam)
    
    # Extract only failures/errors to match the original lambda string output
    violations = [f['message'] for f in all_findings if f['status'] in ('FAIL', 'ERROR')]
    
    if violations:
        report = "\n".join(violations)
        print("Security Findings Discovered:\n" + report)
        
        # Trigger Notification via SNS
        if SNS_TOPIC_ARN:
            sns.publish(
                TopicArn=SNS_TOPIC_ARN,
                Subject="AWS Security Audit Alert - Action Required",
                Message=f"The automated Cloud Security Auditor found the following compliance issues:\n\n{report}"
            )
        return {"status": "Violations Found", "count": len(violations)}
    
    print("Audit complete. Zero infrastructure violations found.")
    return {"status": "Compliant", "count": 0}

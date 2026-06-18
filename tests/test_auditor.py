import pytest
from unittest.mock import MagicMock
import botocore.exceptions

try:
    from auditor import (
        scan_security_groups,
        scan_s3_buckets,
        scan_iam_users,
        run_audit_suite
    )
except ImportError:
    from src.auditor import (
        scan_security_groups,
        scan_s3_buckets,
        scan_iam_users,
        run_audit_suite
    )


def test_scan_security_groups_vulnerable():
    """
    Test that a Security Group open to port 22 on 0.0.0.0/0 is flagged as CRITICAL.
    """
    ec2_client = MagicMock()
    ec2_client.describe_security_groups.return_value = {
        'SecurityGroups': [
            {
                'GroupId': 'sg-123456',
                'GroupName': 'vulnerable-sg',
                'IpPermissions': [
                    {
                        'FromPort': 22,
                        'ToPort': 22,
                        'IpProtocol': 'tcp',
                        'IpRanges': [{'CidrIp': '0.0.0.0/0'}]
                    }
                ]
            }
        ]
    }
    
    findings = scan_security_groups(ec2_client)
    assert len(findings) == 1
    assert findings[0]['resource_id'] == 'sg-123456'
    assert findings[0]['status'] == 'FAIL'
    assert findings[0]['level'] == 'CRITICAL'
    assert "allows public SSH traffic" in findings[0]['message']


def test_scan_security_groups_compliant():
    """
    Test that Security Groups with port 22 restricted or closed are marked as compliant.
    """
    ec2_client = MagicMock()
    ec2_client.describe_security_groups.return_value = {
        'SecurityGroups': [
            {
                'GroupId': 'sg-safe-1',
                'GroupName': 'restricted-ssh',
                'IpPermissions': [
                    {
                        'FromPort': 22,
                        'ToPort': 22,
                        'IpProtocol': 'tcp',
                        'IpRanges': [{'CidrIp': '203.0.113.50/32'}] # Restricted
                    }
                ]
            },
            {
                'GroupId': 'sg-safe-2',
                'GroupName': 'no-ssh',
                'IpPermissions': [
                    {
                        'FromPort': 80,
                        'ToPort': 80,
                        'IpProtocol': 'tcp',
                        'IpRanges': [{'CidrIp': '0.0.0.0/0'}]
                    }
                ]
            }
        ]
    }
    
    findings = scan_security_groups(ec2_client)
    assert len(findings) == 2
    assert all(f['status'] == 'PASS' for f in findings)
    assert all(f['level'] == 'PASS' for f in findings)


def test_scan_security_groups_exception():
    """
    Test that if describe_security_groups throws an exception, it is caught and reported.
    """
    ec2_client = MagicMock()
    ec2_client.describe_security_groups.side_effect = Exception("AWS Access Denied")
    
    findings = scan_security_groups(ec2_client)
    assert len(findings) == 1
    assert findings[0]['status'] == 'ERROR'
    assert findings[0]['level'] == 'CRITICAL'
    assert "AWS Access Denied" in findings[0]['message']


def test_scan_s3_buckets_various_states():
    """
    Test S3 Bucket scanning across:
      - Full Block (Compliant)
      - Partial Block (Non-Compliant)
      - NoSuchPublicAccessBlockConfiguration error (Non-Compliant)
      - Random API failure (Error)
    """
    s3_client = MagicMock()
    s3_client.list_buckets.return_value = {
        'Buckets': [
            {'Name': 'fully-blocked-bucket'},
            {'Name': 'partially-blocked-bucket'},
            {'Name': 'missing-config-bucket'},
            {'Name': 'api-fail-bucket'}
        ]
    }
    
    # Setup exceptions on mock
    s3_client.exceptions = MagicMock()
    s3_client.exceptions.ClientError = botocore.exceptions.ClientError
    
    def mock_get_pab(Bucket):
        if Bucket == 'fully-blocked-bucket':
            return {
                'PublicAccessBlockConfiguration': {
                    'BlockPublicAcls': True,
                    'IgnorePublicAcls': True,
                    'BlockPublicPolicy': True,
                    'RestrictPublicBuckets': True
                }
            }
        elif Bucket == 'partially-blocked-bucket':
            return {
                'PublicAccessBlockConfiguration': {
                    'BlockPublicAcls': True,
                    'IgnorePublicAcls': False,
                    'BlockPublicPolicy': True,
                    'RestrictPublicBuckets': False
                }
            }
        elif Bucket == 'missing-config-bucket':
            err_response = {'Error': {'Code': 'NoSuchPublicAccessBlockConfiguration', 'Message': 'Missing'}}
            raise botocore.exceptions.ClientError(err_response, 'GetPublicAccessBlock')
        else:
            raise Exception("API Timeout")

    s3_client.get_public_access_block.side_effect = mock_get_pab
    
    findings = scan_s3_buckets(s3_client)
    assert len(findings) == 4
    
    # 1. Fully blocked (PASS)
    f_full = next(f for f in findings if f['resource_id'] == 'fully-blocked-bucket')
    assert f_full['status'] == 'PASS'
    
    # 2. Partially blocked (FAIL - WARNING)
    f_partial = next(f for f in findings if f['resource_id'] == 'partially-blocked-bucket')
    assert f_partial['status'] == 'FAIL'
    assert f_partial['level'] == 'WARNING'
    assert "does not have full Public Access Block" in f_partial['message']
    
    # 3. Missing config (FAIL - WARNING)
    f_missing = next(f for f in findings if f['resource_id'] == 'missing-config-bucket')
    assert f_missing['status'] == 'FAIL'
    assert f_missing['level'] == 'WARNING'
    assert "missing a Public Access Block" in f_missing['message']
    
    # 4. API Timeout (ERROR - WARNING)
    f_fail = next(f for f in findings if f['resource_id'] == 'api-fail-bucket')
    assert f_fail['status'] == 'ERROR'
    assert f_fail['level'] == 'WARNING'
    assert "API Timeout" in f_fail['message']


def test_scan_iam_users_mfa():
    """
    Test IAM User scanning for MFA:
      - Compliant (MFA enabled)
      - Non-Compliant (No MFA enabled)
    """
    iam_client = MagicMock()
    iam_client.list_users.return_value = {
        'Users': [
            {'UserName': 'user-with-mfa'},
            {'UserName': 'user-no-mfa'}
        ]
    }
    
    def mock_list_mfa(UserName):
        if UserName == 'user-with-mfa':
            return {'MFADevices': [{'SerialNumber': 'arn:aws:iam::1234:mfa/user-with-mfa'}]}
        return {'MFADevices': []}
        
    iam_client.list_mfa_devices.side_effect = mock_list_mfa
    
    findings = scan_iam_users(iam_client)
    assert len(findings) == 2
    
    f_mfa = next(f for f in findings if f['resource_id'] == 'user-with-mfa')
    assert f_mfa['status'] == 'PASS'
    
    f_no_mfa = next(f for f in findings if f['resource_id'] == 'user-no-mfa')
    assert f_no_mfa['status'] == 'FAIL'
    assert f_no_mfa['level'] == 'WARNING'
    assert "does not have MFA enabled" in f_no_mfa['message']


def test_run_audit_suite():
    """
    Test aggregate run_audit_suite gathers all scans.
    """
    ec2 = MagicMock()
    s3 = MagicMock()
    iam = MagicMock()
    
    ec2.describe_security_groups.return_value = {'SecurityGroups': []}
    s3.list_buckets.return_value = {'Buckets': []}
    iam.list_users.return_value = {'Users': []}
    
    findings = run_audit_suite(ec2, s3, iam)
    # Since we returned empty results, findings should be empty (no resources to check)
    assert len(findings) == 0

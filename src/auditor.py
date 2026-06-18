import logging

logger = logging.getLogger("cloud-security-auditor")

def scan_security_groups(ec2_client):
    """
    Scans EC2 Security Groups for public SSH access (port 22 open to 0.0.0.0/0).
    Returns a list of structured finding dictionaries.
    """
    findings = []
    try:
        security_groups = ec2_client.describe_security_groups()
        for sg in security_groups.get('SecurityGroups', []):
            sg_id = sg.get('GroupId', 'Unknown-ID')
            sg_name = sg.get('GroupName', 'Unknown-Name')
            is_violating = False
            
            for permission in sg.get('IpPermissions', []):
                from_port = permission.get('FromPort')
                to_port = permission.get('ToPort')
                
                # Check if port 22 is included in the range
                # If from_port or to_port is None, it could represent all ports (-1)
                port_22_open = False
                if from_port is not None and to_port is not None:
                    if from_port <= 22 <= to_port:
                        port_22_open = True
                elif permission.get('IpProtocol') == '-1': # All protocols/ports
                    port_22_open = True
                
                if port_22_open:
                    for ip_range in permission.get('IpRanges', []):
                        if ip_range.get('CidrIp') == '0.0.0.0/0':
                            is_violating = True
                            break
                if is_violating:
                    break
            
            if is_violating:
                findings.append({
                    "resource_type": "SecurityGroup",
                    "resource_id": sg_id,
                    "resource_name": sg_name,
                    "status": "FAIL",
                    "level": "CRITICAL",
                    "message": f"CRITICAL: Security Group {sg_id} ({sg_name}) allows public SSH traffic (0.0.0.0/0)."
                })
            else:
                findings.append({
                    "resource_type": "SecurityGroup",
                    "resource_id": sg_id,
                    "resource_name": sg_name,
                    "status": "PASS",
                    "level": "PASS",
                    "message": f"Security Group {sg_id} ({sg_name}) is compliant (no public SSH access)."
                })
    except Exception as e:
        logger.error(f"Error scanning EC2 Security Groups: {e}")
        findings.append({
            "resource_type": "SecurityGroup",
            "resource_id": "All",
            "resource_name": "EC2 Security Groups",
            "status": "ERROR",
            "level": "CRITICAL",
            "message": f"Error scanning EC2 Security Groups: {str(e)}"
        })
    return findings


def scan_s3_buckets(s3_client):
    """
    Scans S3 Buckets for Public Access Block settings.
    Returns a list of structured finding dictionaries.
    """
    findings = []
    try:
        buckets = s3_client.list_buckets()
        for bucket in buckets.get('Buckets', []):
            bucket_name = bucket.get('Name')
            try:
                # Check Public Access Block configuration
                pab = s3_client.get_public_access_block(Bucket=bucket_name)
                config = pab.get('PublicAccessBlockConfiguration', {})
                
                is_fully_blocked = (
                    config.get('BlockPublicAcls') and 
                    config.get('IgnorePublicAcls') and 
                    config.get('BlockPublicPolicy') and 
                    config.get('RestrictPublicBuckets')
                )
                
                if not is_fully_blocked:
                    findings.append({
                        "resource_type": "S3Bucket",
                        "resource_id": bucket_name,
                        "resource_name": bucket_name,
                        "status": "FAIL",
                        "level": "WARNING",
                        "message": f"WARNING: S3 Bucket '{bucket_name}' does not have full Public Access Block enabled."
                    })
                else:
                    findings.append({
                        "resource_type": "S3Bucket",
                        "resource_id": bucket_name,
                        "resource_name": bucket_name,
                        "status": "PASS",
                        "level": "PASS",
                        "message": f"S3 Bucket '{bucket_name}' has full Public Access Block enabled."
                    })
            except s3_client.exceptions.ClientError as e:
                err_code = e.response.get('Error', {}).get('Code')
                if err_code == 'NoSuchPublicAccessBlockConfiguration':
                    findings.append({
                        "resource_type": "S3Bucket",
                        "resource_id": bucket_name,
                        "resource_name": bucket_name,
                        "status": "FAIL",
                        "level": "WARNING",
                        "message": f"WARNING: S3 Bucket '{bucket_name}' is missing a Public Access Block configuration entirely."
                    })
                else:
                    logger.error(f"Error scanning S3 bucket {bucket_name}: {e}")
                    findings.append({
                        "resource_type": "S3Bucket",
                        "resource_id": bucket_name,
                        "resource_name": bucket_name,
                        "status": "ERROR",
                        "level": "WARNING",
                        "message": f"Error scanning S3 bucket {bucket_name}: {str(e)}"
                    })
            except Exception as e:
                logger.error(f"Unexpected error scanning S3 bucket {bucket_name}: {e}")
                findings.append({
                    "resource_type": "S3Bucket",
                    "resource_id": bucket_name,
                    "resource_name": bucket_name,
                    "status": "ERROR",
                    "level": "WARNING",
                    "message": f"Error scanning S3 bucket {bucket_name}: {str(e)}"
                })
    except Exception as e:
        logger.error(f"Error listing S3 buckets: {e}")
        findings.append({
            "resource_type": "S3Bucket",
            "resource_id": "All",
            "resource_name": "S3 Buckets",
            "status": "ERROR",
            "level": "WARNING",
            "message": f"Error listing S3 buckets: {str(e)}"
        })
    return findings


def scan_iam_users(iam_client):
    """
    Scans IAM Users to verify that Multi-Factor Authentication (MFA) is enabled.
    Returns a list of structured finding dictionaries.
    """
    findings = []
    try:
        users = iam_client.list_users()
        for user in users.get('Users', []):
            username = user.get('UserName')
            try:
                mfa_devices = iam_client.list_mfa_devices(UserName=username)
                if not mfa_devices.get('MFADevices', []):
                    findings.append({
                        "resource_type": "IAMUser",
                        "resource_id": username,
                        "resource_name": username,
                        "status": "FAIL",
                        "level": "WARNING",
                        "message": f"WARNING: IAM User '{username}' does not have MFA enabled."
                    })
                else:
                    findings.append({
                        "resource_type": "IAMUser",
                        "resource_id": username,
                        "resource_name": username,
                        "status": "PASS",
                        "level": "PASS",
                        "message": f"IAM User '{username}' has MFA enabled."
                    })
            except Exception as e:
                logger.error(f"Error scanning IAM user {username}: {e}")
                findings.append({
                    "resource_type": "IAMUser",
                    "resource_id": username,
                    "resource_name": username,
                    "status": "ERROR",
                    "level": "WARNING",
                    "message": f"Error scanning IAM user {username}: {str(e)}"
                })
    except Exception as e:
        logger.error(f"Error listing IAM users: {e}")
        findings.append({
            "resource_type": "IAMUser",
            "resource_id": "All",
            "resource_name": "IAM Users",
            "status": "ERROR",
            "level": "WARNING",
            "message": f"Error scanning IAM users: {str(e)}"
        })
    return findings


def run_audit_suite(ec2_client, s3_client, iam_client):
    """
    Runs the full security audit suite and returns a combined list of findings.
    """
    all_findings = []
    all_findings.extend(scan_security_groups(ec2_client))
    all_findings.extend(scan_s3_buckets(s3_client))
    all_findings.extend(scan_iam_users(iam_client))
    return all_findings

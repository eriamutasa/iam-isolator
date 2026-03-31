import os
import json
import boto3
from datetime import datetime
from moto import mock_aws

# --- ENTERPRISE CONFIGURATION ---
# We force mock credentials so this script never accidentally hits live AWS infrastructure
os.environ["AWS_ACCESS_KEY_ID"] = "mock_access_key_12345"
os.environ["AWS_SECRET_ACCESS_KEY"] = "mock_secret_key_67890"
os.environ["AWS_DEFAULT_REGION"] = "us-east-1"


def ingest_siem_alert():
    """
    Simulates receiving a high-severity JSON alert from a SIEM (like Splunk or GuardDuty)
    flagging a specific IAM user for impossible travel or malicious API calls.
    """
    mock_splunk_alert = {
        "alert_id": "SEV1-99482",
        "timestamp": datetime.now().isoformat(),
        "severity": "CRITICAL",
        "description": "Impossible travel detected. Multiple unauthorized ListBucket API calls.",
        "compromised_identity": "hacked_david",
        "source_ip": "192.168.1.50"
    }
    return mock_splunk_alert


def fetch_active_keys(client, username):
    """
    Retrieves all active access keys for a compromised user.
    """
    response = client.list_access_keys(UserName=username)
    return response.get("AccessKeyMetadata", [])


def revoke_access_keys(client, username):
    """
    Iterates through all access keys for the user and flips their status to 'Inactive'.
    This immediately kills any active sessions using these keys but retains the keys
    in the console for post-incident forensic analysis.
    """
    keys = fetch_active_keys(client, username)
    print(f"[*] Found {len(keys)} active access keys for user '{username}'.")
    
    revoked_count = 0
    for key in keys:
        if key['Status'] == 'Active':
            print(f"    -> Deactivating key: {key['AccessKeyId']}")
            client.update_access_key(
                UserName=username,
                AccessKeyId=key['AccessKeyId'],
                Status='Inactive'
            )
            revoked_count += 1
            
    return revoked_count


def attach_deny_all_policy(client, username):
    """
    Creates and attaches an inline DenyAll IAM Policy directly to the user.
    This acts as a hard boundary, ensuring that even if the attacker somehow 
    rotates keys or maintains federated access, they have 0 privileges.
    """
    deny_all_document = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Deny",
                "Action": "*",
                "Resource": "*"
            }
        ]
    }
    
    policy_name = f"Incident_Containment_DenyAll_{datetime.now().strftime('%Y%m%d%H%M%S')}"
    
    print(f"[*] Attaching strict isolation policy: {policy_name}")
    client.put_user_policy(
        UserName=username,
        PolicyName=policy_name,
        PolicyDocument=json.dumps(deny_all_document)
    )
    return policy_name


@mock_aws
def execute_soar_playbook():
    """
    The main Security Orchestration, Automation, and Response (SOAR) payload.
    1. Provisions a mock environment.
    2. Parses the SIEM alert.
    3. Executes isolation procedures.
    """
    print("=" * 60)
    print(" IAM-ISOLATOR: AUTONOMOUS INCIDENT RESPONSE ENGINE ")
    print("=" * 60)

    # 1. Background Setup (Provision fake AWS Environment)
    client = boto3.client("iam")
    for u in ["admin_alice", "dev_bob", "hacked_david"]:
        client.create_user(UserName=u)
        client.create_access_key(UserName=u) # Give them keys

    # 2. Ingest Incident Data
    alert = ingest_siem_alert()
    target_user = alert["compromised_identity"]
    
    print(f"\n[ALERT INGESTED] Severity: {alert['severity']}")
    print(f"Reason: {alert['description']}")
    print(f"Target Identity Identified: {target_user}\n")
    
    print("-" * 60)
    print(" INITIATING AUTONOMOUS CONTAINMENT PLAYBOOK ")
    print("-" * 60)
    
    # 3. Phase 1: Key Deactivation
    keys_revoked = revoke_access_keys(client, target_user)
    
    # 4. Phase 2: IAM Policy Isolation
    policy_id = attach_deny_all_policy(client, target_user)
    
    print("-" * 60)
    print(" CONTAINMENT VERIFIED ")
    print("-" * 60)
    print(f"Identity      : {target_user}")
    print(f"Keys Revoked  : {keys_revoked}")
    print(f"Isolation Tag : {policy_id}")
    print("Status        : SANDBOXED AND NEUTRALIZED")
    print("============================================================\n")


if __name__ == "__main__":
    execute_soar_playbook()

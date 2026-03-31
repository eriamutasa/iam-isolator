# IAM-Isolator: Autonomous Cloud Containment Engine

An enterprise-grade Security Orchestration, Automation, and Response (SOAR) script written in Python (`boto3`). Designed to ingest simulated SIEM alerts, identify compromised AWS identities, and systematically execute automated containment protocols without human intervention.

## Architectural Flow

1. **Alert Ingestion**: Parses JSON payloads mimicking critical telemetry from SIEMs (Splunk, GuardDuty).
2. **Access Key Revocation**: Dynamically lists active AWS Access Keys for the compromised user and forces a status update to `Inactive`. This immediately kills active malicious sessions while preserving the keys for forensic analysis.
3. **Policy-Based Isolation**: Programmatically generates and attaches an inline `DenyAll` IAM policy directly to the user record, successfully severing them from all AWS resources regardless of existing group matrices.

## Execution

This repository utilizes the `moto` framework to execute offline AWS environment mocks, ensuring maximum safety and zero architectural drift during testing.

```bash
# 1. Install Dependencies
pip install -r requirements.txt

# 2. Execute the Autonomous Containment Playbook
python isolator.py
```

## Security Posture Alignment
This architecture aligns perfectly with the 2026 Shift-Left and Detection-as-Code paradigms, minimizing the Time-to-Containment (TTC) metric from hours (human SOC response) to milliseconds (Python response).

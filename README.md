# CloudGuard — AWS Security Auditor

A read-only, Python-based cloud security learning project. It audits selected AWS controls and produces JSON findings with remediation guidance. Initial implementation is AI-assisted.

## Quick start (no AWS account needed)
```sh
python cloudguard.py --demo
python -m unittest discover -s tests -v
```

## Live AWS audit
Install Python 3.10+ and run `python -m pip install -r requirements.txt`. Configure an existing authorized AWS CLI/SDK profile using short-lived credentials, preferably IAM Identity Center. Never commit credentials. Ask your administrator to review the example read-only policy before granting access.

```sh
python cloudguard.py --profile my-profile --region ap-south-1 --output audit.json
```

The tool calls IAM, S3, EC2 and CloudTrail APIs over the SDK's default certificate-verified HTTPS connections (AWS Signature Version 4 for these services). It never changes resources. Live mode can incur AWS API charges; use only accounts you are authorized to audit.

## Controls
- IAM human-user MFA: flags console users without an MFA device.
- IAM managed policies: flags explicit Allow statements with Action and Resource wildcards (not a complete effective-permission analysis).
- S3: checks account and bucket public-access blocks, bucket policy public status, and default encryption configuration.
- EC2: checks unrestricted IPv4/IPv6 ingress to SSH and RDP; checks unencrypted EBS volumes.
- CloudTrail: checks for at least one logging multi-region trail in the selected region's view.

## Architecture
```mermaid
flowchart LR
 A[Demo or AWS SDK] --> B[Read-only collectors]
 B --> C[Security rules]
 C --> D[Severity and remediation]
 D --> E[JSON report]
```

Each check returns PASS, FAIL or UNKNOWN. API failures are recorded as UNKNOWN, never treated as evidence of compliance. Findings are heuristics, not penetration tests or compliance certification. Region-specific checks cover the selected region only. MFA does not assess federated users. S3 policy status does not establish effective public accessibility; organization controls and ACLs can also affect access. All new S3 uploads have baseline encryption; default encryption is not proof of encryption for historical objects. CloudTrail check does not prove every event is captured.

## Personal validation
Run the demo and tests, inspect report findings, then use a sandbox AWS account with approved read-only access to compare findings with the AWS console. No live AWS audit or deployment is claimed by this repository. Do not publish live audit reports containing account identifiers or resource names.

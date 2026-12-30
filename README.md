# epack-collector-aws

Collects AWS account security posture metrics for the epack ecosystem.

## Features

- **Configurable collection depth**: an optional `level` config knob (`trust` / `audit` / `internal`) controls how much detail to collect. See [docs/levels.md](docs/levels.md) for the artifact contract and per-surface field breakdowns.
- **Multi-account support**: collect from multiple AWS accounts in a single run.
- **IAM**: MFA coverage, password policies, access-key rotation, root-account state, and the SAML providers and IAM Identity Center roles people sign in through; per-user / per-role inventory + full credential report at higher levels.
- **S3**: encryption, public-access blocks, versioning, logging; per-bucket policy / ACL / lifecycle at higher levels.
- **RDS**: encryption, public accessibility, deletion protection, backups, Multi-AZ; per-instance / per-cluster rows.
- **Network**: security-group analysis; per-VPC and per-SG-rule inventory, with flow log status at the internal level.
- **WAF**: web ACL coverage of internet-facing entry points (application load balancers, CloudFront distributions) and rate-limiting enforcement; per-ACL rule inventory at higher levels.
- **Account security services**: CloudTrail, AWS Config (with per-rule compliance), GuardDuty (with finding notification and per-finding triage), Security Hub, Inspector (with its coverage and open findings in each scanned region).
- **Identity Center (IAM Identity Center / AWS SSO)**: the instance in any scanned region, whether users' MFA is set at an external identity provider, and user / group / permission-set inventory.
- **Lambda**: deprecated runtime detection, public Function URL detection, per-function metadata (env var KEYS only — values never collected).
- **EC2**: IMDSv2 enforcement, public-IP exposure, default-VPC residency, unencrypted-volume detection.
- **CloudWatch Logs**: retention + customer-KMS coverage, per-log-group inventory.
- **KMS**: customer-managed key rotation, pending-deletion detection.
- **Secrets Manager + SSM Parameter Store**: rotation + customer-KMS coverage; metadata only — secret values are never read (enforced by build-time lint).

## Installation

```bash
go install github.com/locktivity/epack-collector-aws/cmd/epack-collector-aws@latest
```

Or build from source:

```bash
git clone https://github.com/locktivity/epack-collector-aws
cd epack-collector-aws
make build
```

## Configuration

### Collection Level

An optional `level` config field controls how much detail the collector gathers.
Three values: `trust` (default — pass/fail posture only), `audit` (adds
per-resource breakdowns and access detail), `internal` (adds user activity and
finding detail for investigations). Levels are cumulative — `internal` ⊃ `audit` ⊃ `trust`.

```yaml
collectors:
  aws:
    source: "locktivity/epack-collector-aws@^1"
    config:
      level: audit       # optional; defaults to trust
      role_arn: arn:aws:iam::123456789012:role/EpackCollectorRole
```

Unrecognized values downgrade to `trust` with a stderr warning. The active
level appears in the output as the top-level `collected_at_level` field. See
[docs/levels.md](docs/levels.md) for the per-surface field breakdown.

### Authentication Modes

The collector supports two authentication modes via the `auth_mode` option:

- **`oidc`** - Uses an OIDC token for credential-free authentication: GitHub Actions' own in a workflow, or a token file named by `AWS_WEB_IDENTITY_TOKEN_FILE` elsewhere, such as GitLab CI (recommended)
- **`assume_role`** - Uses standard AssumeRole with optional external_id (default for backward compatibility)

### Single Account with OIDC (Recommended)

```yaml
collectors:
  aws:
    source: "locktivity/epack-collector-aws@^0.1.0"
    config:
      auth_mode: "oidc"
      role_arn: "arn:aws:iam::123456789012:role/EpackCollectorRole"
      regions:
        - us-east-1
        - us-west-2
    secrets:
      - ACTIONS_ID_TOKEN_REQUEST_URL
      - ACTIONS_ID_TOKEN_REQUEST_TOKEN
```

### Single Account with AssumeRole

```yaml
collectors:
  aws:
    source: "locktivity/epack-collector-aws@^0.1.0"
    config:
      auth_mode: "assume_role"
      role_arn: "arn:aws:iam::123456789012:role/EpackCollectorRole"
      external_id: "unique-external-id"
      label: "production"
      regions:
        - us-east-1
        - us-west-2
```

### Multi-Account

```yaml
collectors:
  aws:
    source: "locktivity/epack-collector-aws@^0.1.0"
    config:
      auth_mode: "oidc"  # or "assume_role"
      accounts:
        - role_arn: "arn:aws:iam::111111111111:role/EpackCollectorRole"
          label: "production"
        - role_arn: "arn:aws:iam::222222222222:role/EpackCollectorRole"
          label: "staging"
      regions:
        - us-east-1
        - us-west-2
    secrets:
      - ACTIONS_ID_TOKEN_REQUEST_URL
      - ACTIONS_ID_TOKEN_REQUEST_TOKEN
```

### Default Credentials

If no `role_arn` or `accounts` specified, the collector uses the default AWS credential chain (environment variables, config file, instance profile).

## Required IAM Permissions

The collector needs read-only AWS permissions in each target account, tiered
by collection level. The full policy and per-level action lists are on the
[configuration page](docs/configuration.md#required-iam-permissions).

## Output

The collector outputs JSON with posture metrics for each account. The example
below shows the trust-level shape; audit and internal levels add per-resource
inventory arrays inside each surface (see [docs/levels.md](docs/levels.md)).
The full machine-readable shape is in [docs/schema/v1.0.0.json](docs/schema/v1.0.0.json).

```json
{
  "schema_version": "1.0.0",
  "collected_at": "2024-01-15T10:30:00Z",
  "collected_at_level": "trust",
  "accounts": [
    {
      "account_alias": "production",
      "regions": ["us-east-1", "us-west-2"],
      "iam": {
        "iam_users_present": true,
        "iam_user_count": 20,
        "access_key_user_count": 5,
        "mfa_enabled": 95,
        "mfa_enabled_user_count": 19,
        "hardware_mfa_enabled": 0,
        "hardware_mfa_enabled_user_count": 0,
        "access_keys_rotated": 80,
        "access_keys_rotated_user_count": 4,
        "saml_provider_count": 0,
        "identity_center_saml_provider_count": 1,
        "identity_center_role_count": 3,
        "root_mfa_enabled": true,
        "root_credentials_present": true,
        "root_password_present": true,
        "root_access_keys_exist": false,
        "root_signing_certificates_present": false,
        "root_access_protected": true,
        "root_organizations_features_evaluated": true,
        "root_credentials_management_feature_enabled": true,
        "root_sessions_feature_enabled": true
      },
      "s3": {
        "bucket_count": 20,
        "public_access_blocked": 100,
        "public_access_blocked_bucket_count": 20,
        "default_encryption_enabled": 95,
        "default_encryption_enabled_bucket_count": 19,
        "default_encryption_evaluated_count": 20,
        "default_encryption_inferred_count": 0,
        "default_encryption_unknown_count": 0,
        "versioning_enabled": 60,
        "versioning_enabled_bucket_count": 12,
        "logging_enabled": 44,
        "logging_enabled_bucket_count": 8,
        "log_sink_bucket_count": 2,
        "logging_required_bucket_count": 18,
        "account_public_access_block_enabled": true
      },
      "rds": {
        "database_count": 10,
        "instance_count": 8,
        "encrypted_at_rest": 100,
        "encrypted_at_rest_database_count": 10,
        "publicly_accessible": 0,
        "publicly_accessible_instance_count": 0,
        "deletion_protection": 90,
        "deletion_protection_database_count": 9,
        "backup_retention_adequate": 100,
        "backup_retention_adequate_database_count": 10,
        "multi_az_enabled": 80,
        "multi_az_enabled_database_count": 8
      },
      "network": {
        "security_group_count": 50,
        "open_to_world_ssh": 2,
        "open_to_world_ssh_security_group_count": 1,
        "open_to_world_rdp": 0,
        "open_to_world_rdp_security_group_count": 0
      },
      "account_security": {
        "cloudtrail": {
          "enabled": true,
          "multi_region_enabled": true,
          "organization_trail_enabled": true,
          "trail_status_evaluated_count": 1,
          "trail_status_inferred_count": 0,
          "trail_status_unknown_count": 0
        },
        "config": {
          "enabled": true,
          "recorder_running": true
        },
        "guardduty": {
          "enabled": true,
          "enabled_in_all_regions": false,
          "enabled_region_count": 2,
          "region_count": 17,
          "unremediated_findings_over_48h": 1,
          "finding_notification": {
            "detector_regions_count": 2,
            "detector_regions_routed_count": 2,
            "detector_regions_reaching_subscriber_count": 2
          }
        },
        "security_hub": {
          "enabled": true,
          "cis_aws_foundations_benchmark_level_1": {
            "enabled": true,
            "scored_controls": 50,
            "compliance_percent": 88,
            "compliance_state": "WARNING",
            "passed_controls": 44,
            "failed_controls": 3,
            "warning_controls": 3,
            "not_available_controls": 1
          },
          "cis_aws_foundations_benchmark_level_2": {
            "enabled": true,
            "scored_controls": 67,
            "compliance_percent": 82,
            "compliance_state": "FAILED",
            "passed_controls": 55,
            "failed_controls": 8,
            "warning_controls": 4,
            "not_available_controls": 2
          },
          "cis_aws_foundations_benchmark_unknown_level": {
            "enabled": true,
            "scored_controls": 10,
            "compliance_percent": 90,
            "compliance_state": "FAILED",
            "passed_controls": 9,
            "failed_controls": 1,
            "warning_controls": 0,
            "not_available_controls": 0
          }
        },
        "inspector": {
          "enabled": true,
          "unpatched_server_percent": 25,
          "total_affected_resources": 8,
          "unpatched_resources": 2
        }
      },
      "identity_center": {
        "enabled": true,
        "instance_status": "ACTIVE",
        "instance_type": "organization",
        "user_count": 47,
        "external_id_user_count": 47,
        "mfa_evidence": "external_idp",
        "group_count": 12,
        "permission_set_count": 8,
        "regions_checked": ["us-east-1", "us-west-2"]
      },
      "lambda": {
        "function_count": 23,
        "deprecated_runtime_count": 2
      },
      "ec2": {
        "instance_count": 14,
        "imdsv2_required_count": 14,
        "public_ip_count": 1,
        "default_vpc_count": 0,
        "instances_with_unencrypted_volume_count": 0
      },
      "cloudwatch_logs": {
        "log_group_count": 87,
        "log_groups_without_retention_count": 5,
        "log_groups_without_customer_kms_count": 80
      },
      "kms": {
        "customer_managed_key_count": 3,
        "cmks_with_rotation_disabled_count": 0,
        "cmks_pending_deletion_count": 0
      },
      "secrets_manager": {
        "secret_count": 12,
        "secrets_without_rotation_count": 3,
        "secrets_without_customer_kms_count": 12,
        "secrets_pending_deletion_count": 0
      },
      "ssm_parameters": {
        "parameter_count": 156,
        "secure_string_count": 24,
        "secure_strings_without_customer_kms_count": 24
      }
    }
  ]
}
```

Trust-level fields are always present. Audit and internal levels add
`<surface>.<inventory_array>` fields (e.g., `lambda.functions`, `ec2.instances`)
inside each surface — see [docs/levels.md](docs/levels.md) for the
artifact contract and per-surface field breakdowns.

Each percentage is a whole number rounded down, with the count it is taken of
beside it, such as `mfa_enabled_user_count` for `mfa_enabled`, and the count it
is over, such as `iam_user_count`.

The collector also writes three files in shared formats. See
[docs/overview.md](docs/overview.md#normalized-artifacts).

- `artifacts/aws.cloud-posture.json`, in the `evidencepack/cloud-posture@v1`
  format, has storage, database, network, logging, backup, and threat
  detection for each account.
- `artifacts/aws.access-posture.json`, in the `evidencepack/access-posture@v1`
  format, has how people sign in, the IAM users and admins, the root users,
  the access keys, the root user's included, with what each can do, and the
  AWS accounts outside the organization that a role lets in without MFA.
- `artifacts/aws.vuln-scanning.json`, in the `evidencepack/vuln-scanning@v1`
  format, has Amazon Inspector's coverage and open findings for EC2
  instances, ECR images, and Lambda functions.

From the audit level these files also hold the account IDs and the counts
behind their percentages.

A value the collector could not read, such as a percentage whose source call
was denied, is null. The run's result artifact
(`artifacts/aws.collector-result.json` under the default collector name)
records each value left out with a code such as `permission_denied` or
`rate_limited`, and the AWS call that failed. When AWS's denial names the IAM
action, the gap names it in `missing_permission`, and its warning says where
to allow it. A percentage over an empty population, such as `mfa_enabled` with
no IAM users or `public_access_blocked` with no buckets, is also null, and the
count it is over is 0. The result also records the steps of the run and the
identity the collector signed in as, with `auth_method` set to
`workload_identity` for a role assumed with a web identity token or
`access_key` for static access keys. The run fails only when its configuration
is invalid or no configured account can be signed in to, and its exit code
then says why: a rejected token or access key exits 3 with `auth_failed`. An
account that fails to sign in while others succeed is listed under
`failed_accounts`.

## Upgrading from v0.1.x

The v0.2.x line is backward-compatible at the schema layer: all new fields
are additive and the schema version stays at `1.0.0`. A consumer written
against a v0.1.x pack still reads the same trust-level signals it always
did.

What's new:

- **`collected_at_level`** is a new top-level field on the output. Always
  present; one of `"trust"`, `"audit"`, `"internal"`.
- **Seven new top-level surfaces** appear under each `AccountPosture`:
  `identity_center`, `lambda`, `ec2`, `cloudwatch_logs`, `kms`,
  `secrets_manager`, `ssm_parameters`. Their trust-level aggregates are
  populated by default (no config change needed).
- **`level` config knob** is added; default is `trust` (zero behavior change
  from v0.1.x if omitted).
- **Existing surfaces gain inventory arrays** at audit/internal level
  (`iam.users`, `s3.buckets`, etc.). At trust level they are absent, for
  the "collected vs not collected" contract. See
  [docs/levels.md](docs/levels.md#artifact-contract-absent-vs--vs-).

What you may need to do:

- **Update your IAM role** to include the new permissions if you want to
  run at `audit` or `internal` level (see the
  [Required IAM Permissions](#required-iam-permissions) section). Without
  them the new surfaces' values are null, recorded as `permission_denied`,
  with a diagnostic warning.
- **No code change** needed for consumers that ignore unknown fields.

## Development

```bash
# Build
make build

# Test
make test

# Lint
make lint

# Conformance at the epack version go.mod pins, as CI runs it
make conformance

# Rewrite docs/schema/trace-map.json after changing collector code or tests
make trace-map

# SDK conformance test
make sdk-test
```

## License

Apache 2.0

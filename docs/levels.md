# Collection Levels

The AWS collector accepts an optional `level` config knob controlling how
much detail it gathers. There are three levels, and they are cumulative:
`internal` is a strict superset of `audit`, which is a strict superset of
`trust`. No level removes a field that a lower level produced.

## The three levels

| Level | Question it answers | What's in the artifact |
|---|---|---|
| `trust` (default) | Are controls operating effectively? | Aggregates and pass/fail flags only. No account IDs, ARNs, or names of users, resources, or findings. |
| `audit` | Can a reviewer independently verify the controls? | Per-resource rows with identifying names and configuration detail, including who and what has access: users, roles and their trust policies, permission sets and their policies, bucket policies, and security group rules. No per-user activity. |
| `internal` | Can someone investigate and remediate issues? | Per-user activity, finding payloads, per-rule Config compliance, flow log status, bucket ACLs, key ARNs, descriptions, and tags. |

## Configuration

Set the level in your epack.yaml under the collector's `config` block:

```yaml
collectors:
  aws:
    source: locktivity/epack-collector-aws@^0.8.0
    config:
      level: audit
      role_arn: arn:aws:iam::123456789012:role/EpackCollectorRole
      regions:
        - us-east-1
        - us-west-2
```

Default is `trust` when the key is absent or empty. Unrecognized values
(typos, future levels we don't know about) downgrade to `trust` with a
stderr warning. The collector never silently upgrades to a higher level.

The active level appears in the output artifact as the top-level
`collected_at_level` field.

## Identifiers

A trust artifact holds no identifier of your accounts or resources. These
fields appear from the audit level:

- `accounts[].account_id`
- `failed_accounts[].account_id` and `failed_accounts[].role_arn`
- `iam.root_organization_id`
- `account_security.guardduty.finding_notification.administrator_account_id`
- `identity_center.instance_arn`, `identity_center.instance_owner_account_id`,
  and `identity_center.identity_store_id`

Names you set yourself stay at every level: `account_label` and
`failed_accounts[].label` from the configuration, and `account_alias`, the
account's IAM alias.

The same holds for `diagnostics`. At trust, `account_errors` and `warnings`
name an account by its configured label, as `(default credentials)`, or by
its position in the configuration, such as `account 2`. They give a failed
call's AWS error code, such as `AccessDenied`, and not AWS's message, which
often holds the caller's role ARN and the account ID. A warning about one
resource says what kind of resource it is, such as `a KMS key`, without its
name or ID. At audit and above, they name the account by its ID or role ARN,
quote AWS's message, and name the resource.

## What each level adds, per surface

### IAM (`iam`)

- **trust**: `iam_users_present`, MFA / hardware-MFA / access-key-rotation
  percentages and the user counts they are taken of, literal root MFA state,
  root credential-presence flags, root access protection, centralized root
  access feature evidence when the caller is the Organizations management
  account or delegated administrator, the count of SAML providers the account
  trusts, and the counts of roles and SAML providers IAM Identity Center
  created in the account. When the access-posture file is collected, every
  role and the organization's accounts are also listed for its connected
  apps, and `organization_accounts_evaluated` says whether the organization's
  accounts were read. The role inventory itself is written from the audit
  level. The policies of each IAM user with an active access key, and of its
  groups, are read then too, with the user's permissions boundary, for the
  file's unrestricted and write access percentages at every level and their
  counts from the audit level.
- **audit**: `root_organization_id`, the organization the centralized root
  access features were read from. `users[]` (per-user MFA + access-key +
  console flags, the names of the groups the user belongs to, the user's own
  policies: the ARNs of the attached managed policies and the names of the
  inline ones, and the ARN of the policy that is its permissions boundary), `groups[]` (the same two policy lists for each group that
  has a member),
  `roles[]` (per-role ARN, external-trust flag, wildcard-principal flag,
  the foreign principal account IDs, a best-effort
  `external_trust_in_org` determination backed by the
  `organization_accounts_evaluated` marker, and `trust_policy_json`, the
  decoded trust policy document verbatim).
- **internal**: `credential_report` (full per-user activity from the IAM
  credential report: last-used dates, key rotation dates, password state).

### S3 (`s3`)

- **trust**: bucket count; per-bucket aggregate percentages for public access
  blocked after applying account-level S3 Block Public Access, evaluated
  default encryption, versioning, logging, each with the bucket count it is
  taken of; account-level public-access-block flag; public-access-block
  unknown count; default-encryption evaluated, inferred, and unknown counts;
  log sink bucket count. The `logging_enabled` percentage excludes server
  access log destination buckets from the denominator (they don't need their
  own logging).
- **audit**: `buckets[]` per-bucket row (the same data the percentages were
  computed from, plus region, `is_log_sink` flag, and `policy`, the bucket
  policy document verbatim). `default_encryption_enabled`
  is `null` when the bucket's encryption setting could not be evaluated. A
  `default_encryption_error_code` value records either the collection gap or a
  documented-baseline inference.
- **internal**: per-bucket gains `acl` and `lifecycle` sub-objects fetched
  via per-bucket API calls.

### RDS (`rds`)

- **trust**: aggregate percentages for encryption, public accessibility,
  deletion protection, backup retention adequacy, Multi-AZ, each with the
  database count it is taken of, plus database-port ingress counts: instances
  whose security groups allow ingress from the internet on the listening
  port, and instances left unevaluated (reachability there is unproven, not
  open).
- **audit**: `instances[]` and `clusters[]` per-resource rows. Instance rows
  carry the database-port ingress verdict: `db_port_ingress_evaluated`,
  `db_port_open_to_internet`, and `db_port_ingress_sources`, the CIDR blocks
  and source security groups allowed to reach the listening port (null when
  unevaluated, `[]` when nothing is allowed).
- **internal**: rows gain `latest_restorable_time` (point-in-time recovery
  target).

### Network (`network`)

- **trust**: aggregate percentages for SSH/RDP open-to-world, each with the
  security group count it is taken of.
- **audit**: `vpcs[]`, `security_groups[]` per-resource rows. Security group
  rows carry per-rule `ingress_rules[]` with CIDR blocks and source-SG
  references.
- **internal**: VPC rows gain flow-log provenance: `flow_logs_evaluated`,
  `flow_logs_enabled` when evaluated, and `flow_logs_error_code` when the
  status read failed.

### Account Security (`account_security`)

Top-level booleans for each service (CloudTrail / Config / GuardDuty /
Security Hub / Inspector) at trust; per-resource inventories at audit;
per-rule / per-finding detail at internal.

- **CloudTrail**: trust includes trail-status evaluated / inferred / unknown
  counts. Organization shadow trails whose status read is blocked are counted
  as inferred coverage and tagged in `trails[]` at audit. `trails[]` is deduped
  by trail ARN and carries KMS, log-validation, organization-trail, and
  trail-status provenance flags; `kms_key_arn` + `cloudwatch_logs_arn` per
  trail land at internal.
- **Config**: `recorders[]` at audit; `rules[]` per-rule compliance state at
  internal.
- **GuardDuty**: trust includes the `finding_notification` routing summary.
  `finding_notification.administrator_account_id`, `detectors[]` per-region,
  and `finding_notification.rules[]` per-rule at audit; `findings[]` per
  unarchived high-or-critical finding at internal.
- **Security Hub**: enabled-standards inventory + integration count at audit.
- **Inspector**: the unpatched and affected EC2 instance counts the
  percentage is taken from at trust; raw finding counts at audit.

### IAM Identity Center (`identity_center`)

- **trust**: enabled flag, instance metadata (region, status, and whether it
  is an organization or account instance), user / group / permission-set
  counts, the count of users with an external ID from SCIM provisioning,
  `mfa_evidence`, and the regions whose instance listing answered. The
  instance is looked for in every scanned region.
- **audit**: the instance's identifiers (`instance_arn`, the owning account's
  `instance_owner_account_id`, and `identity_store_id`), and the full access
  model. `users[]` (id, login, display name,
  primary email, and whether the user has an external ID from SCIM
  provisioning; identity-system inventories are audit-level evidence, and no
  PII beyond the primary email is collected), `groups[]` with
  `member_user_ids`, `permission_sets[]` (name, session duration,
  managed-policy count, `managed_policy_arns`, `has_inline_policy`,
  provisioned account IDs), and `account_assignments[]`
  (principal to permission set to account edges, meaningful only when
  `assignments_evaluated` is true, capped with truncation companions).
  Joining these reconstructs who can access which account with which
  permission set, entirely within the pack.
- **internal**: no additions.

### Lambda (`lambda`)

- **trust**: function count, deprecated-runtime count.
- **audit**: `functions[]` per-function row (runtime, `role_arn`, memory, timeout,
  has-VPC, has-function-URL with auth type, has-resource-policy,
  deprecated-runtime flag), plus `public_function_url_count` aggregate.
- **internal**: rows gain `arn`, `kms_key_arn`, `layer_arns[]`,
  `architectures[]`, `package_type`, `env_var_names[]` (KEYS ONLY; values
  are never collected).

### EC2 (`ec2`)

- **trust**: aggregate counts for running instances, IMDSv2-required,
  public IPs, default-VPC residency, instances with at-least-one-unencrypted-volume.
- **audit**: `instances[]` per-instance row (type, state, launch time,
  image, VPC + subnet, in-default-VPC flag, public IP, IMDS config,
  security groups, root volume encrypted, `iam_instance_profile_arn`,
  `key_name`).
- **internal**: rows gain `tags` (capped at 50 per instance), `attached_volume_ids[]`.

### ECS (`ecs`)

- **trust**: cluster and service counts with capacity posture (autoscaling,
  circuit breakers, public IPs, load balancing), plus
  `exec_enabled_service_count`: services with ECS Exec enabled, which
  allows an interactive shell into running containers.
- **audit**: `services[]` per-service rows, including
  `execute_command_enabled` per service.

### CloudWatch Logs (`cloudwatch_logs`)

- **trust**: log group count, count of groups without a retention policy,
  count using AWS-managed (vs customer-managed) KMS encryption.
- **audit**: `log_groups[]` per-group row (retention, stored bytes,
  creation time, has-customer-KMS).
- **internal**: rows gain `arn` and `kms_key_arn`.

### KMS (`kms`)

Scoped to CUSTOMER-managed keys only. AWS-managed keys offer no posture lever.

- **trust**: customer-managed key count, count of keys KMS can rotate
  (symmetric, with key material KMS generated) that have rotation disabled,
  count pending deletion.
- **audit**: `keys[]` per-key row (state, usage, spec, origin, multi-region,
  creation/deletion dates, rotation flag, aliases).
- **internal**: rows gain `description`.

### Secrets Manager (`secrets_manager`)

Secret VALUES are never collected. Value-reading APIs are forbidden in
collector source by build-time lint.

- **trust**: secret count, count without auto-rotation, count without
  customer-managed KMS, count pending deletion.
- **audit**: `secrets[]` per-secret row (ARN, timestamps, rotation flag +
  period, has-customer-KMS, primary region, owning service).
- **internal**: rows gain `description` (borderline sensitive; customers
  occasionally embed context like "Stripe production"), `kms_key_arn`,
  `rotation_lambda_arn`, `tags`.

### SSM Parameter Store (`ssm_parameters`)

Parameter VALUES are never collected. Value-reading APIs are forbidden in
collector source by build-time lint.

- **trust**: parameter count, SecureString count, count of SecureStrings
  without customer-managed KMS.
- **audit**: `parameters[]` per-parameter row (type, data type, version,
  tier, last-modified date + user, has-customer-KMS).
- **internal**: rows gain `description` and `kms_key_arn`.

### WAF (`waf`)

- **trust**: web ACL count, coverage of internet-facing entry points
  (`internet_facing_alb_coverage_pct` over internet-facing application load
  balancers, `distribution_coverage_pct` over enabled CloudFront
  distributions, each with the covered count it is taken of), and
  `rate_limiting_enforced`: whether any web ACL with an attached resource has
  an active blocking rate-based rule.
  `regions_evaluated_count` and `cloudfront_scope_evaluated` record which
  scopes were actually read.
- **audit**: `web_acls[]` per-ACL rows: name, scope, region, default action,
  attached resource count, logging state, and per-rule detail (action, rate
  limit and aggregate key for rate-based rules, managed rule group names).
- **internal**: rows gain `arn`, `associated_resource_arns[]`, and
  `logging_destination_arn`, identifying the exact resources each web ACL is
  attached to.

## Artifact contract: absent vs `[]` vs `[...]`

Level-gated array fields in the artifact follow a strict contract that lets
consumers read fields without consulting `collected_at_level`:

- **absent**: the field is not collected at the active level. (Trust-only
  collection leaves out every audit / internal field.)
- **`[]`**: the field WAS collected; the fleet is empty.
- **`[...]`**: the field was collected and has rows.
- **`null`**: the collector tried to read the field and could not. The run's
  result artifact records why.

The same contract applies to internal-level pointer fields like
`iam.credential_report`: absent when not collected, `null` when the report
could not be read, and a populated object (possibly with an empty inner
`users` array) when collected.

### Per-resource scalar fields use a different contract

Single-value optional fields on a per-resource row (for example,
`kms_key_arn` on a Lambda function, or `description` on a Secrets Manager
secret) use the standard JSON `omitempty` convention: the field is omitted
from the artifact when the underlying resource doesn't have that
attribute. This is **per-resource nullability**, not **per-level gating**,
and the surrounding array's presence already tells you the row was
collected.

## Truncation

Several inventories impose per-surface caps (e.g., 10,000 S3 buckets,
5,000 KMS keys) to keep artifact size bounded for very large estates.
When a cap is hit, the inventory carries two companion fields:

- `<inventory>_truncated`: `true` when the cap was applied.
- `<inventory>_dropped_count`: how many rows were dropped.

A diagnostic warning is also emitted at the top-level `diagnostics.warnings`.
Each surface defines its own truncation sort key so the most posture-relevant
rows survive (e.g., Lambda functions sort by `last_modified` DESC; KMS keys
by `creation_date` DESC; GuardDuty findings by severity DESC).

## Privacy and storage at higher levels

Some risks worth flagging when running at `audit` or `internal`:

- **Packs at these levels contain identifying data.** From `audit` they hold
  user lists, group rosters, the names of the policies each IAM user has,
  role and bucket policies, and security group rules. `internal` adds user
  activity, secret descriptions, and tags. Treat the resulting artifacts as
  you would treat any cloud-inventory export.
- **Downgrades leave stale data.** If you collect at `internal` Monday and
  switch to `trust` Tuesday, Monday's artifact still contains internal
  data. There is no automatic purge of historical packs.
- **Large estates at these levels can exceed default timeouts.** For
  accounts with thousands of resources, set a longer `--timeout` in
  epack.yaml.

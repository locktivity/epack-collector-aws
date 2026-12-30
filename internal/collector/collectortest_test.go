package collector

import (
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/locktivity/epack-collector-aws/internal/aws"
	"github.com/locktivity/epack/componentsdk"
	"github.com/locktivity/epack/componentsdk/collectortest"
)

// kitOperations lists every operation the collector calls.
var kitOperations = []string{
	"github.id_token.get",
	"aws.sts.AssumeRoleWithWebIdentity",
	"aws.sts.GetCallerIdentity",
	"aws.ec2.DescribeRegions",
	"aws.iam.ListAccountAliases",
	"aws.iam.GenerateCredentialReport",
	"aws.iam.GetCredentialReport",
	"aws.iam.GetAccountSummary",
	"aws.iam.GetAccountPasswordPolicy",
	"aws.iam.ListOrganizationsFeatures",
	"aws.iam.ListMFADevices",
	"aws.iam.ListRoles",
	"aws.iam.ListSAMLProviders",
	"aws.iam.GetAccountAuthorizationDetails",
	"aws.iam.ListAttachedUserPolicies",
	"aws.iam.ListUserPolicies",
	"aws.iam.ListGroupsForUser",
	"aws.iam.ListAttachedGroupPolicies",
	"aws.iam.ListGroupPolicies",
	"aws.iam.GetPolicy",
	"aws.iam.GetPolicyVersion",
	"aws.iam.GetUserPolicy",
	"aws.iam.GetGroupPolicy",
	"aws.iam.GetUser",
	"aws.organizations.ListAccounts",
	"aws.s3.ListBuckets",
	"aws.s3.GetBucketLocation",
	"aws.s3.GetPublicAccessBlock",
	"aws.s3.GetBucketEncryption",
	"aws.s3.GetBucketVersioning",
	"aws.s3.GetBucketLogging",
	"aws.s3.GetBucketPolicy",
	"aws.s3.GetBucketAcl",
	"aws.s3.GetBucketLifecycleConfiguration",
	"aws.s3.GetObjectLockConfiguration",
	"aws.s3control.GetPublicAccessBlock",
	"aws.cloudfront.ListDistributions",
	"aws.rds.DescribeDBInstances",
	"aws.rds.DescribeDBClusters",
	"aws.rds.DescribeDBParameters",
	"aws.rds.DescribeEventSubscriptions",
	"aws.sns.ListSubscriptionsByTopic",
	"aws.ec2.DescribeVpcs",
	"aws.ec2.DescribeFlowLogs",
	"aws.ec2.DescribeSecurityGroups",
	"aws.ec2.GetManagedPrefixListEntries",
	"aws.ec2.DescribeInstances",
	"aws.ec2.DescribeVolumes",
	"aws.ec2.DescribeSnapshots",
	"aws.ec2.DescribeImages",
	"aws.lambda.ListFunctions",
	"aws.lambda.GetPolicy",
	"aws.lambda.ListAliases",
	"aws.lambda.ListFunctionUrlConfigs",
	"aws.cloudwatchlogs.DescribeLogGroups",
	"aws.cloudwatch.DescribeAlarms",
	"aws.elasticloadbalancingv2.DescribeLoadBalancers",
	"aws.elasticloadbalancingv2.DescribeListeners",
	"aws.elasticloadbalancingv2.DescribeTargetGroups",
	"aws.sesv2.ListConfigurationSets",
	"aws.sesv2.GetConfigurationSet",
	"aws.sesv2.ListEmailIdentities",
	"aws.sesv2.GetEmailIdentity",
	"aws.ecs.ListClusters",
	"aws.ecs.ListServices",
	"aws.ecs.DescribeServices",
	"aws.applicationautoscaling.DescribeScalableTargets",
	"aws.applicationautoscaling.DescribeScalingPolicies",
	"aws.autoscaling.DescribePolicies",
	"aws.autoscaling.DescribeAutoScalingGroups",
	"aws.kms.ListAliases",
	"aws.kms.ListKeys",
	"aws.kms.DescribeKey",
	"aws.kms.GetKeyRotationStatus",
	"aws.secretsmanager.ListSecrets",
	"aws.ssm.DescribeParameters",
	"aws.wafv2.ListWebACLs",
	"aws.wafv2.GetWebACL",
	"aws.wafv2.GetRuleGroup",
	"aws.wafv2.ListResourcesForWebACL",
	"aws.wafv2.GetLoggingConfiguration",
	"aws.cloudtrail.DescribeTrails",
	"aws.cloudtrail.GetTrailStatus",
	"aws.cloudtrail.GetEventSelectors",
	"aws.configservice.DescribeConfigurationRecorders",
	"aws.configservice.DescribeConfigurationRecorderStatus",
	"aws.configservice.DescribeConfigRules",
	"aws.configservice.DescribeComplianceByConfigRule",
	"aws.configservice.DescribeConfigRuleEvaluationStatus",
	"aws.guardduty.ListDetectors",
	"aws.guardduty.GetDetector",
	"aws.guardduty.ListFindings",
	"aws.guardduty.GetFindings",
	"aws.guardduty.GetAdministratorAccount",
	"aws.eventbridge.ListRules",
	"aws.eventbridge.ListTargetsByRule",
	"aws.accessanalyzer.ListAnalyzers",
	"aws.accessanalyzer.ListFindings",
	"aws.securityhub.DescribeHub",
	"aws.securityhub.GetEnabledStandards",
	"aws.securityhub.ListEnabledProductsForImport",
	"aws.securityhub.GetFindings",
	"aws.inspector2.BatchGetAccountStatus",
	"aws.inspector2.ListCoverageStatistics",
	"aws.inspector2.ListFindings",
	"aws.ssoadmin.ListInstances",
	"aws.identitystore.ListUsers",
	"aws.identitystore.ListGroups",
	"aws.identitystore.ListGroupMemberships",
	"aws.ssoadmin.ListPermissionSets",
	"aws.ssoadmin.DescribePermissionSet",
	"aws.ssoadmin.ListAccountsForProvisionedPermissionSet",
	"aws.ssoadmin.ListManagedPoliciesInPermissionSet",
	"aws.ssoadmin.ListCustomerManagedPolicyReferencesInPermissionSet",
	"aws.ssoadmin.GetInlinePolicyForPermissionSet",
	"aws.ssoadmin.ListAccountAssignments",
}

// kitResultPath is where the kit's runs write their collector result.
const kitResultPath = "artifacts/aws.collector-result.json"

// kitSteps are a clean internal-level run's steps in order, with their
// titles: one account's sign-in, the account-wide reads, each surface the
// regions scan, and the security services.
var kitSteps = [][2]string{
	{"sign_in", "Sign in"},
	{"account", "Account alias and regions"},
	{"iam", "IAM users, roles, and password policy"},
	{"s3", "S3 buckets"},
	{"cloudfront", "CloudFront distributions"},
	{"rds", "RDS databases"},
	{"network", "VPCs and security groups"},
	{"lambda", "Lambda functions"},
	{"ec2", "EC2 instances and volumes"},
	{"cloudwatch_logs", "CloudWatch log groups"},
	{"monitoring", "CloudWatch alarms"},
	{"stored_images", "EBS snapshots and AMIs"},
	{"load_balancers", "Load balancers"},
	{"ses", "SES configuration sets and identities"},
	{"ecs", "ECS services"},
	{"auto_scaling", "Auto Scaling groups"},
	{"kms", "KMS keys"},
	{"secrets_manager", "Secrets Manager secrets"},
	{"ssm_parameters", "SSM parameters"},
	{"waf", "WAF web ACLs"},
	{"cloudtrail", "CloudTrail trails"},
	{"config", "AWS Config"},
	{"guardduty", "GuardDuty"},
	{"access_analyzer", "IAM Access Analyzer"},
	{"security_hub", "Security Hub"},
	{"inspector", "Inspector"},
	{"identity_center", "IAM Identity Center"},
}

// kitStepPins pins the steps in order, and that there are no more.
func kitStepPins() map[string]any {
	pins := map[string]any{}
	for i, s := range kitSteps {
		pins[fmt.Sprintf("/steps/%d/name", i)] = s[0]
		pins[fmt.Sprintf("/steps/%d/title", i)] = s[1]
	}
	pins[fmt.Sprintf("/steps/%d", len(kitSteps))] = collectortest.Absent
	return pins
}

// isolateAWSEnvironment keeps the AWS SDK's default configuration from
// reading the developer's or CI's own profile, region, and credentials.
func isolateAWSEnvironment(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_REGION", "AWS_DEFAULT_REGION", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY",
		"AWS_SESSION_TOKEN", "AWS_ROLE_ARN", "AWS_ROLE_SESSION_NAME", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ENDPOINT_URL",
		"AWS_USE_FIPS_ENDPOINT", "AWS_USE_DUALSTACK_ENDPOINT", "AWS_STS_REGIONAL_ENDPOINTS", "AWS_CA_BUNDLE",
		"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_CREDENTIALS_FULL_URI",
	} {
		t.Setenv(key, "")
	}
	t.Setenv("AWS_CONFIG_FILE", "/nonexistent/aws/config")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/nonexistent/aws/credentials")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
}

func kitSuite() collectortest.Suite {
	return collectortest.Suite{
		Spec:    Spec("test", "collectortest"),
		Run:     Run,
		Config:  kitConfig(),
		Secrets: kitCanaries(),
		Clock:   kitClock,
		Scenarios: []collectortest.Scenario{
			{
				// The account-level block covers ACLs only, so each bucket's
				// own block decides it, and a fault on that read leaves a gap.
				// Each per-item call gets its own answer: bob's MFA device is
				// virtual, and the account's snapshot is not public. A count
				// that reads 0, such as the distribution's HTTP origins, is
				// emitted. The group open to the world on all traffic counts
				// as open on SSH and RDP alike. The account owns its
				// organization's Identity Center instance and holds no
				// Identity Center roles, so the instance alone shows it in use.
				Name:      "clean",
				Responses: kitResponses(),
				Expect: map[string]map[string]any{awsPath: {
					"/accounts/0/primary_region":                                                 kitRegion,
					"/accounts/0/s3/account_public_access_block_enabled":                         false,
					"/accounts/0/s3/public_access_blocked":                                       50,
					"/accounts/0/s3/buckets/0/public_access_blocked":                             false,
					"/accounts/0/s3/buckets/1/public_access_blocked":                             true,
					"/accounts/0/account_security/cloudtrail/trails/0/bucket_public_access":      "blocked",
					"/accounts/0/iam/hardware_mfa_enabled":                                       33,
					"/accounts/0/iam/hardware_mfa_enabled_user_count":                            1,
					"/accounts/0/stored_images/snapshot_count":                                   1,
					"/accounts/0/stored_images/public_snapshot_count":                            0,
					"/accounts/0/stored_images/public_snapshots":                                 []any{},
					"/accounts/0/rds/instances/0/dml_logging":                                    "configured",
					"/accounts/0/rds/instances/0/db_port_ingress_sources":                        []any{"sg-0web"},
					"/accounts/0/rds/backup_failure_alerting_reaching_subscriber_count":          1,
					"/accounts/0/load_balancers/load_balancers/0/listeners/1/redirects_to_https": true,
					"/accounts/0/account_security/inspector/patched_findings":                    0,
					"/accounts/0/cloudfront/distributions/0/http_only_origin_count":              0,
					"/accounts/0/cloudfront/distributions/0/match_viewer_origin_count":           0,
					"/accounts/0/auto_scaling/groups/0/suspended_process_count":                  0,
					"/accounts/0/monitoring/alarms/0/other_action_count":                         0,
					"/accounts/0/network/open_to_world_ssh":                                      50,
					"/accounts/0/network/open_to_world_rdp":                                      25,
					"/accounts/0/network/security_groups/3/open_to_world_ssh":                    true,
					"/accounts/0/network/security_groups/3/open_to_world_rdp":                    true,
					"/accounts/0/iam/saml_provider_count":                                        0,
					"/accounts/0/iam/identity_center_role_count":                                 0,
					"/accounts/0/identity_center/instance_status":                                "ACTIVE",
					"/accounts/0/identity_center/instance_owner_account_id":                      kitAccountID,
					"/accounts/0/identity_center/instance_type":                                  "organization",
					"/accounts/0/identity_center/regions_checked":                                []any{kitRegion},
					"/accounts/0/identity_center/external_id_user_count":                         0,
					"/accounts/0/identity_center/mfa_evidence":                                   "manual_required",
				}, cloudPosturePath: {
					"/accounts/0/iam/user_count":                                    2,
					"/accounts/0/iam/mfa_coverage_pct":                              100,
					"/accounts/0/database/public_access_blocked_database_count":     2,
					"/accounts/0/database/public_access_blocked_pct":                100,
					"/accounts/0/storage/network_restricted_pct":                    collectortest.Absent,
					"/accounts/0/storage/network_restricted_storage_resource_count": collectortest.Absent,
				}, accessPosturePath: kitAccessPins(), vulnScanningPath: kitVulnPins(), kitResultPath: kitStepPins()},
			},
			{
				// The account's block sets every flag, so it decides each
				// bucket even though neither bucket's own block can be read.
				Name:      "account block covers unreadable buckets",
				Responses: accountBlockCoversResponses(),
				Expect: map[string]map[string]any{
					awsPath: {
						"/accounts/0/s3/account_public_access_block_enabled":                                true,
						"/accounts/0/s3/public_access_blocked":                                              100,
						"/accounts/0/s3/public_access_block_unknown_count":                                  0,
						"/accounts/0/s3/buckets/0/public_access_blocked":                                    true,
						"/accounts/0/s3/buckets/1/public_access_blocked":                                    true,
						"/accounts/0/account_security/cloudtrail/trails/0/bucket_public_access":             "blocked",
						"/accounts/0/account_security/cloudtrail/trails/1/bucket_public_access":             "blocked",
						"/accounts/0/account_security/cloudtrail/trail_buckets_public_access_blocked_count": 1,
					},
					cloudPosturePath: {"/accounts/0/storage/public_access_blocked_pct": 100},
				},
			},
			{
				// The account's block sets the ACL flags and the log bucket's
				// own block the policy flags. S3 enforces a flag when either
				// side sets it, so the bucket is blocked, and the rows of the
				// trails delivering to it agree with its own row.
				Name:      "account and bucket blocks split the flags",
				Responses: splitBlockResponses(),
				Expect: map[string]map[string]any{awsPath: {
					"/accounts/0/s3/public_access_blocked":                                                  50,
					"/accounts/0/s3/buckets/1/public_access_blocked":                                        true,
					"/accounts/0/account_security/cloudtrail/trails/0/bucket_public_access":                 "blocked",
					"/accounts/0/account_security/cloudtrail/trails/1/bucket_public_access":                 "blocked",
					"/accounts/0/account_security/cloudtrail/trail_buckets_public_access_blocked_count":     1,
					"/accounts/0/account_security/cloudtrail/trail_buckets_public_access_not_blocked_count": 0,
				}},
			},
			{
				Name:      "empty account",
				Responses: emptyAccountResponses(),
				Expect: map[string]map[string]any{awsPath: {
					"/accounts/0/iam/iam_user_count":                                                          0,
					"/accounts/0/iam/mfa_enabled":                                                             nil,
					"/accounts/0/s3/bucket_count":                                                             0,
					"/accounts/0/s3/public_access_blocked":                                                    nil,
					"/accounts/0/rds/database_count":                                                          0,
					"/accounts/0/rds/encrypted_at_rest":                                                       nil,
					"/accounts/0/iam/users":                                                                   []any{},
					"/accounts/0/iam/groups":                                                                  []any{},
					"/accounts/0/lambda/functions":                                                            []any{},
					"/accounts/0/s3/buckets":                                                                  []any{},
					"/accounts/0/account_security/security_hub/integration_count":                             collectortest.Absent,
					"/accounts/0/monitoring/alarm_count":                                                      0,
					"/accounts/0/iam/mfa_enabled_user_count":                                                  0,
					"/accounts/0/s3/public_access_blocked_bucket_count":                                       0,
					"/accounts/0/rds/encrypted_at_rest_database_count":                                        0,
					"/accounts/0/network/open_to_world_ssh_security_group_count":                              0,
					"/accounts/0/waf/covered_internet_facing_alb_count":                                       0,
					"/accounts/0/waf/internet_facing_alb_coverage_pct":                                        nil,
					"/accounts/0/ecs/cluster_count":                                                           0,
					"/accounts/0/account_security/security_hub/enabled":                                       false,
					"/accounts/0/account_security/security_hub/auto_enable_controls":                          collectortest.Absent,
					"/accounts/0/account_security/security_hub/cis_aws_foundations_benchmark_level_1/enabled": false,
					"/accounts/0/account_security/inspector/enabled":                                          false,
					"/accounts/0/account_security/inspector/status_evaluated":                                 false,
					"/accounts/0/account_security/inspector/unpatched_server_percent":                         nil,
				}, cloudPosturePath: {
					"/accounts/0/vuln_scanning/enabled":                         false,
					"/accounts/0/vuln_scanning/unpatched_pct":                   nil,
					"/accounts/0/iam/user_count":                                0,
					"/accounts/0/iam/mfa_coverage_pct":                          nil,
					"/accounts/0/database/public_access_blocked_database_count": 0,
					"/accounts/0/database/public_access_blocked_pct":            nil,
				}, accessPosturePath: {
					"/scopes/0/members/sso_member_count": 0,
					"/members/members_present":           false,
					"/admins/admins_present":             false,
					"/credentials/credentials_present":   false,
					"/root/root_accounts_present":        true,
				}, vulnScanningPath: {
					"/scanners/0/enabled":                false,
					"/scanners/0/resources_present":      false,
					"/scanners/0/coverage_pct":           nil,
					"/scanners/0/scanned_resource_count": 0,
					"/scanners/0/open_critical_present":  false,
					"/scanners/1/enabled":                false,
					"/scanners/1/resource_count":         collectortest.Absent,
					"/scanners/2/coverage_pct":           nil,
				}},
			},
			{
				// An account always has enabled regions, so an empty list is
				// not an answer: every regional surface is left out rather
				// than read as empty.
				Name:      "region list comes back empty",
				Responses: emptyRegionListResponses(),
				Expect: map[string]map[string]any{awsPath: {
					"/accounts/0/regions":            nil,
					"/accounts/0/primary_region":     nil,
					"/accounts/0/ec2/instance_count": nil,
					"/accounts/0/monitoring":         nil,
				}},
			},
			{
				// EC2 fails a read that names a group it does not have, so an
				// answer without the database's group is incomplete. The
				// database's reachability is left out with a gap, not counted
				// as closed.
				Name:      "group read by ID comes back empty",
				Responses: emptyGroupReadResponses(),
				Expect: map[string]map[string]any{awsPath: {
					"/accounts/0/rds/db_port_open_to_internet_count":      nil,
					"/accounts/0/rds/instances/0/db_port_ingress_sources": nil,
				}},
			},
			{
				// A count that reads 0 is emitted, since an absent count reads
				// as unknown.
				Name:      "counts that read zero",
				Responses: zeroCountResponses(),
				Expect: map[string]map[string]any{awsPath: {
					"/accounts/0/account_security/security_hub/integration_count":            0,
					"/accounts/0/account_security/security_hub/product_subscriptions":        []any{},
					"/accounts/0/ecs/services/0/subnet_count":                                0,
					"/accounts/0/cloudfront/distributions/0/http_only_origin_count":          1,
					"/accounts/0/cloudfront/distributions/0/https_only_origin_count":         0,
					"/accounts/0/cloudfront/distributions/0/s3_origin_count":                 0,
					"/accounts/0/account_security/guardduty/finding_notification/rule_count": 0,
				}},
			},
			{
				// The service runs on a capacity provider strategy of
				// FARGATE_SPOT, so DescribeServices leaves its launch type
				// out, and it runs on Fargate.
				Name:      "Fargate service on a capacity provider strategy",
				Responses: capacityProviderResponses("FARGATE_SPOT"),
				Expect: map[string]map[string]any{awsPath: {
					"/accounts/0/ecs/fargate_service_count":         1,
					"/accounts/0/ecs/services/0/launch_type":        collectortest.Absent,
					"/accounts/0/ecs/services/0/capacity_providers": []any{"FARGATE_SPOT"},
					"/accounts/0/ecs/services/0/fargate":            true,
				}},
			},
			{
				// A capacity provider of the cluster's own runs tasks on
				// EC2 instances, not on Fargate.
				Name:      "EC2 service on a capacity provider strategy",
				Responses: capacityProviderResponses("northwind-asg"),
				Expect: map[string]map[string]any{awsPath: {
					"/accounts/0/ecs/fargate_service_count":         0,
					"/accounts/0/ecs/services/0/capacity_providers": []any{"northwind-asg"},
					"/accounts/0/ecs/services/0/fargate":            false,
				}},
			},
			{
				// DescribeServices answers with neither a launch type nor a
				// capacity provider strategy, so whether the service runs on
				// Fargate is unknown.
				Name:      "ECS service with no launch type or capacity provider",
				Responses: capacityProviderResponses(),
				Expect: map[string]map[string]any{awsPath: {
					"/accounts/0/ecs/fargate_service_count": nil,
					"/accounts/0/ecs/services/0/fargate":    nil,
					"/accounts/0/ecs/service_count":         1,
				}},
			},
			{
				// A cluster that runs no service is still a cluster.
				Name:      "ECS cluster with no service",
				Responses: idleClusterResponses(),
				Expect: map[string]map[string]any{awsPath: {
					"/accounts/0/ecs/cluster_count": 2,
					"/accounts/0/ecs/service_count": 1,
				}},
			},
			{
				// An unencrypted root volume reads false.
				Name:      "unencrypted root volume",
				Responses: rootVolumeResponses(kitUnencryptedRootVolume),
				Expect: map[string]map[string]any{awsPath: {
					"/accounts/0/ec2/instances/0/root_volume_encrypted":       false,
					"/accounts/0/ec2/instances_with_unencrypted_volume_count": 1,
				}},
			},
			{
				// DescribeVolumes leaves the instance's root volume out, so
				// whether it is encrypted is unknown.
				Name:      "root volume missing from the volume list",
				Responses: rootVolumeResponses("<volumeSet/>"),
				Expect: map[string]map[string]any{awsPath: {
					"/accounts/0/ec2/instances/0/root_volume_encrypted": collectortest.Absent,
				}},
			},
			{
				// Inspector is on and Security Hub holds none of its
				// findings.
				Name:      "Inspector on with no finding in Security Hub",
				Responses: noInspectorFindingResponses(),
				Expect: map[string]map[string]any{awsPath: {
					"/accounts/0/account_security/inspector/enabled":                  true,
					"/accounts/0/account_security/inspector/total_affected_resources": 0,
					"/accounts/0/account_security/inspector/unpatched_server_percent": nil,
				}, cloudPosturePath: {
					"/accounts/0/vuln_scanning/enabled": true,
				}},
			},
			{
				// The CIS standard was just enabled, and Security Hub has no
				// finding for it yet. New controls stay off.
				Name:      "CIS standard with no finding yet",
				Responses: securityHubResponses(kitHub(false)),
				Expect: map[string]map[string]any{awsPath: {
					"/accounts/0/account_security/security_hub/auto_enable_controls":                                  false,
					"/accounts/0/account_security/security_hub/cis_aws_foundations_benchmark_level_1/enabled":         true,
					"/accounts/0/account_security/security_hub/cis_aws_foundations_benchmark_level_2/enabled":         true,
					"/accounts/0/account_security/security_hub/cis_aws_foundations_benchmark_level_1/scored_controls": 0,
					"/accounts/0/account_security/security_hub/cis_aws_foundations_benchmark_unknown_level/enabled":   true,
				}},
			},
			{
				// DescribeHub answers without AutoEnableControls.
				Name:      "Security Hub without its auto-enable setting",
				Responses: securityHubResponses(kitHub(nil)),
				Expect: map[string]map[string]any{awsPath: {
					"/accounts/0/account_security/security_hub/enabled":              true,
					"/accounts/0/account_security/security_hub/auto_enable_controls": collectortest.Absent,
				}},
			},
			{
				// An instance of the Aurora cluster is publicly accessible,
				// so the cluster can be reached from the internet. The
				// standalone instance cannot.
				Name:      "publicly accessible instance in a cluster",
				Responses: publicClusterMemberResponses(),
				Expect: map[string]map[string]any{cloudPosturePath: {
					"/accounts/0/database/database_count":                       2,
					"/accounts/0/database/public_access_blocked_database_count": 1,
					"/accounts/0/database/public_access_blocked_pct":            50,
				}},
			},
			{
				// eli is assigned to the kit account directly, and dana
				// through the Admins group, so both are its Identity Center
				// members. Their permission set's policies are not read, so
				// the account's admins are unknown.
				Name:      "Identity Center users assigned to the account",
				Responses: assignedUsersResponses(),
				Expect: map[string]map[string]any{accessPosturePath: {
					"/members/sso_member_count":          2,
					"/scopes/0/members/sso_member_count": 2,
					"/scopes/0/members/member_count":     4,
					"/scopes/0/members/sso_coverage_pct": 50,
					"/scopes/0/admins/admin_count":       collectortest.Absent,
				}},
			},
			{
				// The Admins group's members cannot be listed, so how many
				// people its assignment gives the account is unknown.
				Name:      "assigned group's members denied",
				Responses: groupMembersDeniedResponses(),
				Expect: map[string]map[string]any{accessPosturePath: {
					"/members/sso_member_count":            2,
					"/scopes/0/members/sso_member_count":   collectortest.Absent,
					"/scopes/0/members/member_count":       collectortest.Absent,
					"/scopes/0/members/local_member_count": 2,
				}},
			},
			{
				// KMS rotates only symmetric keys whose key material it
				// generated, so the key with imported key material is not
				// counted as having rotation off.
				Name:      "a key KMS cannot rotate",
				Responses: unrotatableKeyResponses(),
				Expect: map[string]map[string]any{awsPath: {
					"/accounts/0/kms/customer_managed_key_count":        2,
					"/accounts/0/kms/cmks_with_rotation_disabled_count": 1,
					"/accounts/0/kms/keys/0/origin":                     "AWS_KMS",
					"/accounts/0/kms/keys/0/rotation_enabled":           false,
					"/accounts/0/kms/keys/1/origin":                     "EXTERNAL",
					"/accounts/0/kms/keys/1/rotation_enabled":           false,
				}},
			},
			{
				// An account whose people all sign in through Identity Center
				// once reported 100% MFA coverage over its zero IAM users.
				Name:      "no IAM users, Identity Center users",
				Responses: kitResponsesWithReport(kitRootOnlyReport),
				Expect: map[string]map[string]any{
					awsPath: {
						"/accounts/0/iam/iam_user_count":                  0,
						"/accounts/0/iam/mfa_enabled":                     nil,
						"/accounts/0/iam/mfa_enabled_user_count":          0,
						"/accounts/0/iam/hardware_mfa_enabled":            nil,
						"/accounts/0/iam/hardware_mfa_enabled_user_count": 0,
						"/accounts/0/iam/access_keys_rotated":             nil,
						"/accounts/0/iam/access_keys_rotated_user_count":  0,
						"/accounts/0/identity_center/user_count":          2,
					},
					accessPosturePath: {
						"/sign_in/sso_configured":                  true,
						"/members/members_present":                 true,
						"/members/member_count":                    2,
						"/members/local_members_present":           false,
						"/members/local_mfa_coverage_pct":          nil,
						"/members/inactive_pct":                    collectortest.Absent,
						"/members/sso_member_count":                2,
						"/members/sso_coverage_pct":                100,
						"/admins/admins_present":                   collectortest.Absent,
						"/admins/admin_share_pct":                  collectortest.Absent,
						"/admins/local_admins_present":             false,
						"/admins/local_admin_mfa_coverage_pct":     nil,
						"/credentials/credentials_present":         false,
						"/credentials/credential_count":            0,
						"/credentials/never_expiring_pct":          nil,
						"/credentials/rotation_overdue_pct":        nil,
						"/scopes/0/members/local_mfa_coverage_pct": nil,
					},
				},
			},
			{
				// With no IAM users, no SAML provider, and no Identity
				// Center, only the root user signs in to the account, and
				// each count reads 0.
				Name:      "no IAM users, no Identity Center",
				Responses: noIdentityCenterResponses(kitRootOnlyReport),
				Expect: map[string]map[string]any{
					awsPath: {
						"/accounts/0/iam/iam_user_count":                      0,
						"/accounts/0/iam/saml_provider_count":                 0,
						"/accounts/0/iam/identity_center_saml_provider_count": 0,
						"/accounts/0/iam/identity_center_role_count":          0,
						"/accounts/0/identity_center/enabled":                 false,
						"/accounts/0/identity_center/regions_checked":         []any{kitRegion},
						"/accounts/0/identity_center/instance_type":           collectortest.Absent,
					},
					accessPosturePath: {
						"/sign_in/sso_configured":   false,
						"/members/member_count":     0,
						"/members/sso_member_count": 0,
						"/members/inactive_pct":     nil,
						"/admins/admin_count":       0,
					},
				},
			},
			{
				// The instance's home region is the second region scanned.
				Name:      "Identity Center instance in a second region",
				Responses: secondRegionInstanceResponses(),
				Config:    map[string]any{"regions": []any{kitRegion, "us-west-2"}},
				Expect: map[string]map[string]any{
					awsPath: {
						"/accounts/0/identity_center/enabled":         true,
						"/accounts/0/identity_center/instance_region": "us-west-2",
						"/accounts/0/identity_center/instance_type":   "organization",
						"/accounts/0/identity_center/regions_checked": []any{kitRegion, "us-west-2"},
					},
					accessPosturePath: {
						"/sign_in/sso_configured":   true,
						"/members/sso_member_count": 2,
					},
					vulnScanningPath: {
						"/scanners/0/enabled":               false,
						"/scanners/0/coverage_pct":          100,
						"/scanners/1/enabled":               false,
						"/scanners/1/resource_count":        collectortest.Absent,
						"/scanners/0/open_critical_present": true,
					},
				},
			},
			{
				// A member account cannot see its organization's instance, so
				// the roles and SAML provider Identity Center leaves in it
				// show it in use, and where its users' MFA is set is unknown.
				Name:      "member account with Identity Center roles",
				Responses: memberAccountResponses(),
				Expect: map[string]map[string]any{
					awsPath: {
						"/accounts/0/iam/identity_center_role_count":          2,
						"/accounts/0/iam/identity_center_saml_provider_count": 1,
						"/accounts/0/iam/saml_provider_count":                 0,
						"/accounts/0/identity_center/enabled":                 false,
					},
					accessPosturePath: {
						"/sign_in/sso_configured":     true,
						"/members/member_count":       collectortest.Absent,
						"/members/local_member_count": 0,
						"/members/sso_member_count":   collectortest.Absent,
					},
				},
			},
			{
				// People who sign in through a SAML provider the account
				// trusts directly are not IAM users, so the provider count
				// shows them.
				Name:      "SAML provider trusted directly",
				Responses: directSAMLResponses(),
				Expect: map[string]map[string]any{
					awsPath: {
						"/accounts/0/iam/saml_provider_count":                 1,
						"/accounts/0/iam/identity_center_saml_provider_count": 0,
					},
					accessPosturePath: {
						"/sign_in/sso_configured":   true,
						"/members/member_count":     0,
						"/members/sso_member_count": 0,
					},
				},
			},
			{
				// Every user has an external ID from SCIM provisioning, which
				// IAM Identity Center records when an identity provider
				// provisions a user, so their MFA is set at that provider.
				// The IDs and their issuer are canaries, so only whether a
				// user has one may reach the artifacts.
				Name:      "Identity Center users from an external identity provider",
				Responses: externalIDUsersResponses(kitRootOnlyReport, kitSCIMIssuer, kitSCIMIssuer),
				Secrets:   externalIDCanaries(),
				Expect: map[string]map[string]any{
					awsPath: {
						"/accounts/0/identity_center/external_id_user_count":  2,
						"/accounts/0/identity_center/mfa_evidence":            "external_idp",
						"/accounts/0/identity_center/users/0/has_external_id": true,
					},
					accessPosturePath: {
						"/sign_in/sso_configured":   true,
						"/members/sso_member_count": 2,
					},
				},
			},
			{
				// An external ID from another issuer, such as an Active
				// Directory sync, does not show an identity provider sets the
				// users' MFA, so the directory reads as Identity Center's own.
				Name:      "Identity Center users with external IDs from another issuer",
				Responses: externalIDUsersResponses(kitRootOnlyReport, kitDirectoryIssuer, kitDirectoryIssuer),
				Secrets:   externalIDCanaries(),
				Expect: map[string]map[string]any{
					awsPath: {
						"/accounts/0/identity_center/external_id_user_count":  0,
						"/accounts/0/identity_center/mfa_evidence":            "manual_required",
						"/accounts/0/identity_center/users/0/has_external_id": false,
						"/accounts/0/identity_center/users/1/has_external_id": false,
					},
					accessPosturePath: {
						"/sign_in/sso_configured":   true,
						"/members/sso_member_count": 2,
					},
				},
			},
			{
				// A credential report that timed out once reported 0% MFA
				// coverage.
				Name:      "credential report never finishes",
				Responses: reportPendingResponses(),
				Expect: map[string]map[string]any{
					awsPath: {
						"/accounts/0/iam/credential_report_error_code":    "CredentialReportTimeout",
						"/accounts/0/iam/iam_user_count":                  nil,
						"/accounts/0/iam/mfa_enabled":                     nil,
						"/accounts/0/iam/mfa_enabled_user_count":          nil,
						"/accounts/0/iam/hardware_mfa_enabled_user_count": nil,
						"/accounts/0/iam/access_keys_rotated_user_count":  nil,
						"/accounts/0/iam/root_mfa_enabled":                true,
					},
					accessPosturePath: {
						"/members/members_present":          collectortest.Absent,
						"/members/local_mfa_coverage_pct":   collectortest.Absent,
						"/admins/admins_present":            collectortest.Absent,
						"/credentials/credentials_present":  collectortest.Absent,
						"/credentials/rotation_overdue_pct": collectortest.Absent,
						"/root/root_mfa_coverage_pct":       100,
					},
				},
			},
			{
				// Inspector's status cannot be read, so whether it is on and
				// what it found are left out. The instances and functions
				// the collector lists still count.
				Name:      "Inspector status denied",
				Responses: inspectorStatusDeniedResponses(),
				Expect: map[string]map[string]any{vulnScanningPath: {
					"/scanners/0/enabled":                collectortest.Absent,
					"/scanners/0/resource_count":         1,
					"/scanners/0/scanned_resource_count": collectortest.Absent,
					"/scanners/0/coverage_pct":           collectortest.Absent,
					"/scanners/0/open_critical_present":  collectortest.Absent,
					"/scanners/1/resource_count":         collectortest.Absent,
				}},
			},
			{
				// Inspector's findings cannot be listed, so its coverage stays
				// and the open findings are left out.
				Name:      "Inspector findings denied",
				Responses: inspectorFindingsDeniedResponses(),
				Expect: map[string]map[string]any{vulnScanningPath: {
					"/scanners/0/enabled":               true,
					"/scanners/0/coverage_pct":          100,
					"/scanners/0/open_critical_present": collectortest.Absent,
					"/scanners/0/overdue_present":       collectortest.Absent,
					"/scanners/0/open_critical_count":   collectortest.Absent,
				}},
			},
			{
				// Inspector is on and has nothing open. The account has no ECR
				// image, and the function is not scanned.
				Name:      "Inspector on with no open finding",
				Responses: inspectorQuietResponses(),
				Expect: map[string]map[string]any{vulnScanningPath: {
					"/scanners/0/coverage_pct":           100,
					"/scanners/0/open_critical_present":  false,
					"/scanners/0/open_high_present":      false,
					"/scanners/0/overdue_present":        false,
					"/scanners/0/open_critical_count":    0,
					"/scanners/1/resources_present":      false,
					"/scanners/1/resource_count":         0,
					"/scanners/1/coverage_pct":           nil,
					"/scanners/2/scanned_resource_count": 0,
					"/scanners/2/coverage_pct":           0,
				}},
			},
			{
				// The count of scanned resources comes in two pages.
				Name:      "Inspector coverage in two pages",
				Responses: coveragePagesResponses(),
				Expect: map[string]map[string]any{vulnScanningPath: {
					"/scanners/0/scanned_resource_count": 1,
					"/scanners/1/scanned_resource_count": 1,
					"/scanners/2/scanned_resource_count": 1,
				}},
			},
			{
				// bob's attached policies come in two pages, and the second
				// has AdministratorAccess, so bob is an admin too. Identity
				// Center has users, so the admin count is left out.
				Name:      "IAM user policies in two pages",
				Responses: adminPolicyPagesResponses(),
				Expect: map[string]map[string]any{accessPosturePath: {
					"/admins/admin_count":                  collectortest.Absent,
					"/admins/local_admin_count":            2,
					"/admins/local_mfa_admin_count":        2,
					"/admins/local_admin_mfa_coverage_pct": 100,
				}},
			},
			{
				// Without Identity Center, the members are alice and bob,
				// who have console passwords. carol has only an access key,
				// so she is a credential. alice is the one admin.
				Name:      "IAM users without Identity Center",
				Responses: noIdentityCenterResponses(kitCredentialReport),
				Expect: map[string]map[string]any{accessPosturePath: {
					"/members/member_count":                2,
					"/members/sso_member_count":            0,
					"/members/sso_coverage_pct":            0,
					"/members/inactive_pct":                0,
					"/admins/admin_count":                  1,
					"/admins/admin_share_pct":              50,
					"/admins/local_admin_mfa_coverage_pct": 100,
					"/credentials/credential_count":        2,
				}},
			},
			{
				// The one call lists every user and group, so none is read on
				// its own. carol has a permissions boundary.
				Name: "IAM users and groups in one call",
				Responses: replaceResponses(replaceItems(kitResponses(), iamUser("carol", kitBoundaryPolicy)),
					iamDenied("aws.iam.ListAttachedUserPolicies", "iam:ListAttachedUserPolicies", "because no identity-based policy allows it"),
					iamDenied("aws.iam.ListAttachedGroupPolicies", "iam:ListAttachedGroupPolicies", "because no identity-based policy allows it"),
					iamDenied("aws.iam.GetUser", "iam:GetUser", "because no identity-based policy allows it")),
				Expect: map[string]map[string]any{awsPath: withPins(kitUserAccessPins(), map[string]any{
					"/accounts/0/iam/users/2/permissions_boundary_arn": kitBoundaryPolicy,
				})},
			},
			{
				// The collector's policy does not allow the one call, so every
				// user and group is read on its own and nothing is left out.
				Name:      "IAM users and groups read one at a time",
				Responses: iamAccessDenied(replaceItems(kitResponses(), iamUser("carol", kitBoundaryPolicy))),
				Expect: map[string]map[string]any{awsPath: withPins(kitUserAccessPins(), map[string]any{
					"/accounts/0/iam/users/2/permissions_boundary_arn": kitBoundaryPolicy,
				})},
			},
			{
				// PowerUserAccess on bob's developers group can change or
				// delete any resource, so bob is an admin too.
				Name: "PowerUserAccess through a group",
				Responses: replaceItems(noIdentityCenterResponses(kitCredentialReport),
					attachedGroupPolicies("developers", "arn:aws:iam::aws:policy/PowerUserAccess")),
				Expect: map[string]map[string]any{accessPosturePath: {
					"/admins/admin_count":     2,
					"/admins/admin_share_pct": 100,
				}},
			},
			{
				// bob has an inline policy, whose document is not read, so
				// whether he is an admin is unknown. alice still makes
				// admins_present true.
				Name:      "inline policy",
				Responses: replaceItems(noIdentityCenterResponses(kitCredentialReport), inlineUserPolicies("bob", "deploy")),
				Expect: map[string]map[string]any{accessPosturePath: {
					"/admins/admins_present":    true,
					"/admins/admin_count":       collectortest.Absent,
					"/admins/local_admin_count": collectortest.Absent,
				}},
			},
			{
				// No IAM user's policies can be read, so the admins are left
				// out with a partial gap. The members still count.
				Name:      "IAM user policies denied",
				Responses: adminPoliciesDeniedResponses(),
				Expect: map[string]map[string]any{accessPosturePath: {
					"/members/member_count":                4,
					"/members/local_member_count":          2,
					"/admins/admins_present":               collectortest.Absent,
					"/admins/admin_count":                  collectortest.Absent,
					"/admins/local_admin_mfa_coverage_pct": collectortest.Absent,
				}},
			},
			{
				// carol's key has AdministratorAccess on her alone, so it is
				// unrestricted. alice's is limited to the office's addresses.
				Name:      "access key with full access",
				Responses: carolKeyResponses([]string{kitAdminPolicy}, nil, ""),
				Expect: map[string]map[string]any{accessPosturePath: {
					"/credentials/unrestricted_credential_count": 1,
					"/credentials/unrestricted_pct":              50,
					"/credentials/write_access_credential_count": 2,
					"/credentials/write_access_pct":              100,
				}},
			},
			{
				// ReadOnlyAccess only reads, so carol's key can neither
				// write nor do everything.
				Name:      "read-only access key",
				Responses: carolKeyResponses([]string{kitReadOnlyPolicy}, nil, ""),
				Expect: map[string]map[string]any{accessPosturePath: {
					"/credentials/unrestricted_credential_count":          0,
					"/credentials/unrestricted_pct":                       0,
					"/credentials/write_access_credential_count":          1,
					"/credentials/write_access_pct":                       50,
					"/scopes/0/credentials/write_access_credential_count": 1,
				}},
			},
			{
				// carol's inline policy lets her key put objects in one
				// bucket, which writes, and is no full access.
				Name: "access key that writes to one bucket",
				Responses: carolKeyResponses([]string{kitReadOnlyPolicy}, map[string]string{"deploy": `{"Version":"2012-10-17","Statement":[` +
					`{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":"arn:aws:s3:::northwind-app/*"}]}`}, ""),
				Expect: map[string]map[string]any{accessPosturePath: {
					"/credentials/unrestricted_credential_count": 0,
					"/credentials/write_access_credential_count": 2,
					"/credentials/write_access_pct":              100,
				}},
			},
			{
				// The no-access group's inline policy denies every action,
				// which takes back what platform-admins allows, so carol's
				// key can do nothing, as the sandbox's keys can.
				Name:      "access key denied everything",
				Responses: deniedCarolResponses(),
				Expect: map[string]map[string]any{accessPosturePath: {
					"/credentials/unrestricted_credential_count": 0,
					"/credentials/unrestricted_pct":              0,
					"/credentials/write_access_credential_count": 1,
					"/credentials/write_access_pct":              50,
				}},
			},
			{
				// carol's one allow holds only from the office's addresses,
				// so her key's full access is limited to them.
				Name: "access key limited to a source by its allow",
				Responses: carolKeyResponses(nil, map[string]string{"from-office": `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"*","Resource":"*",` +
					`"Condition":{"IpAddress":{"aws:SourceIp":"203.0.113.0/24"}}}}`}, ""),
				Expect: map[string]map[string]any{accessPosturePath: {
					"/credentials/unrestricted_credential_count": 0,
					"/credentials/write_access_credential_count": 2,
				}},
			},
			{
				// carol's deny from outside a set of addresses lists every
				// IPv4 address, so it limits nothing.
				Name: "access key with every address as its source",
				Responses: carolKeyResponses([]string{kitAdminPolicy}, map[string]string{"anywhere": `{"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":"*","Resource":"*",` +
					`"Condition":{"NotIpAddress":{"aws:SourceIp":["0.0.0.0/0"]}}}}`}, ""),
				Expect: map[string]map[string]any{accessPosturePath: {
					"/credentials/unrestricted_credential_count": 1,
					"/credentials/unrestricted_pct":              50,
				}},
			},
			{
				// carol's permissions boundary may take back what
				// AdministratorAccess allows, and it is not evaluated, so
				// both values are left out. alice's key still counts.
				Name:      "access key of a user with a permissions boundary",
				Responses: carolKeyResponses([]string{kitAdminPolicy}, nil, kitBoundaryPolicy),
				Expect: map[string]map[string]any{accessPosturePath: {
					"/credentials/credential_count":                       2,
					"/credentials/unrestricted_credential_count":          collectortest.Absent,
					"/credentials/unrestricted_pct":                       collectortest.Absent,
					"/credentials/write_access_credential_count":          collectortest.Absent,
					"/credentials/write_access_pct":                       collectortest.Absent,
					"/scopes/0/credentials/unrestricted_credential_count": collectortest.Absent,
				}},
			},
			{
				// The root user's access key can do everything, whatever
				// the account's policies, so it counts with the IAM users'
				// keys. It is overdue for rotation and was never used.
				Name:      "access key on the root user",
				Responses: rootKeyResponses(),
				Expect: map[string]map[string]any{
					accessPosturePath: {
						"/root/root_access_keys_present":                 true,
						"/credentials/credential_count":                  3,
						"/credentials/unused_credential_count":           1,
						"/credentials/rotation_overdue_credential_count": 2,
						"/credentials/rotation_overdue_pct":              67,
						"/credentials/unrestricted_credential_count":     2,
						"/credentials/unrestricted_pct":                  67,
						"/credentials/write_access_credential_count":     3,
						"/credentials/write_access_pct":                  100,
					},
					cloudPosturePath: {
						"/accounts/0/iam/access_key_user_count":             3,
						"/accounts/0/iam/access_key_rotation_compliant_pct": 33,
					},
					awsPath: {"/accounts/0/iam/access_key_user_count": 2},
				},
			},
			{
				// AdministratorAccess's document cannot be read, so carol's
				// key is unknown. alice's is known not to be unrestricted,
				// since her own policy limits its source, and whether it
				// can write is unknown. The admins are still counted by
				// the policies' names.
				Name: "policy document denied",
				Responses: replaceResponses(kitResponses(),
					iamDenied("aws.iam.GetPolicyVersion", "iam:GetPolicyVersion", "because no identity-based policy allows the iam:GetPolicyVersion action")),
				Expect: map[string]map[string]any{accessPosturePath: {
					"/credentials/credential_count":              2,
					"/credentials/unrestricted_credential_count": collectortest.Absent,
					"/credentials/write_access_pct":              collectortest.Absent,
					"/admins/local_admin_count":                  1,
				}},
			},
			{
				// The PostgreSQL instance keeps no automated backups, so the
				// shortest retention is the Aurora cluster's. The detailed
				// minimum still shows the instance's 0 days.
				Name:      "database with backups off",
				Responses: backupsOffResponses(true),
				Expect: map[string]map[string]any{
					cloudPosturePath: {"/accounts/0/backup/retention_days_min": 14},
					awsPath:          {"/accounts/0/rds/backup_retention_min": 0},
				},
			},
			{
				// The one database keeps no automated backups, so no
				// database has any, and the minimum is null.
				Name:      "only database with backups off",
				Responses: backupsOffResponses(false),
				Expect: map[string]map[string]any{cloudPosturePath: {
					"/accounts/0/database/database_count": 1,
					"/accounts/0/backup":                  map[string]any{"retention_days_min": nil},
				}},
			},
			{
				// vendor-audit trusts an account outside the organization,
				// so the account is a connected app.
				Name:      "role trusting an account outside the organization",
				Responses: rolesResponses(kitVendorRole),
				Expect: map[string]map[string]any{
					awsPath: {"/accounts/0/iam/roles/0/external_trust_in_org": false},
					accessPosturePath: {
						"/connected_apps/apps_present": true,
						"/connected_apps/app_count":    1,
					},
				},
			},
			{
				// Two roles trust one outside account, through its root and
				// through a role in it, so it counts once. The second role
				// also trusts deploy's account, which is in the
				// organization.
				Name: "two roles trusting one outside account",
				Responses: rolesResponses(kitVendorRole,
					kitTrusting("vendor-scan", `{"AWS":["arn:aws:iam::999988887777:role/scanner","444455556666"]}`)),
				Expect: map[string]map[string]any{accessPosturePath: {
					"/connected_apps/apps_present": true,
					"/connected_apps/app_count":    1,
				}},
			},
			{
				// deploy trusts an account in the organization, which is
				// the organization's own.
				Name:      "role trusting an account in the organization",
				Responses: rolesResponses(kitDeployRole),
				Expect: map[string]map[string]any{
					awsPath: {"/accounts/0/iam/roles/0/external_trust_in_org": true},
					accessPosturePath: {
						"/connected_apps/apps_present": false,
						"/connected_apps/app_count":    0,
					},
				},
			},
			{
				// The roles trust a service, the account's GitHub Actions
				// OIDC provider, Identity Center's SAML provider, and the
				// account itself, which let in the account's own workloads
				// and people.
				Name: "roles trusting only services, identity providers, and the account",
				Responses: rolesResponses(kitCollectorRole,
					kitTrusting("key-rotator", `{"Service":["lambda.amazonaws.com","scheduler.amazonaws.com"]}`),
					kitTrusting("sso-admins", `{"Federated":"arn:aws:iam::111122223333:saml-provider/AWSSSO_kit1111222233334444_DO_NOT_DELETE"}`),
					kitTrusting("break-glass", `{"AWS":"arn:aws:iam::111122223333:root"}`)),
				Expect: map[string]map[string]any{accessPosturePath: {
					"/connected_apps/apps_present": false,
					"/connected_apps/app_count":    0,
				}},
			},
			{
				// A role trusts every principal, and whom it admits depends
				// on its conditions, which are not evaluated, so the count
				// is left out. vendor-audit's account still makes
				// apps_present true.
				Name:      "role trusting every principal",
				Responses: rolesResponses(kitVendorRole, kitTrusting("open", `"*"`)),
				Expect: map[string]map[string]any{
					awsPath: {"/accounts/0/iam/roles/1/has_wildcard_principal": true},
					accessPosturePath: {
						"/connected_apps/apps_present": true,
						"/connected_apps/app_count":    collectortest.Absent,
					},
				},
			},
			{
				// vendor-admins lets people in an outside account assume it
				// only with MFA, so they sign in as people and the account
				// is no connected app. The role inventory still shows the
				// trust.
				Name: "role trusting an outside account with MFA",
				Responses: rolesResponses(kitRole{"vendor-admins", []string{
					kitStatement(`{"AWS":"arn:aws:iam::999988887777:root"}`, kitMFACondition),
				}}),
				Expect: map[string]map[string]any{
					awsPath: {
						"/accounts/0/iam/roles/0/has_external_trust":         true,
						"/accounts/0/iam/roles/0/external_trust_account_ids": []any{"999988887777"},
						"/accounts/0/iam/roles/0/external_trust_in_org":      false,
					},
					accessPosturePath: {
						"/connected_apps/apps_present": false,
						"/connected_apps/app_count":    0,
					},
				},
			},
			{
				// vendor-ops lets people in an outside account in with MFA,
				// and the vendor's integration with its external ID and no
				// MFA, so the account is a connected app.
				Name: "MFA and external ID statements for one outside account",
				Responses: rolesResponses(kitRole{"vendor-ops", []string{
					kitStatement(`{"AWS":"arn:aws:iam::999988887777:root"}`, kitMFACondition),
					kitStatement(`{"AWS":"arn:aws:iam::999988887777:role/integration"}`, kitExternalIDCondition),
				}}),
				Expect: map[string]map[string]any{accessPosturePath: {
					"/connected_apps/apps_present": true,
					"/connected_apps/app_count":    1,
				}},
			},
			{
				// The listing of every role is denied, so whether a role
				// lets another account in is unknown. Identity Center's
				// roles are still listed.
				Name:      "role list refused",
				Responses: rolesDeniedResponses(),
				Expect: map[string]map[string]any{
					awsPath: {
						"/accounts/0/iam/roles":                      nil,
						"/accounts/0/iam/identity_center_role_count": 0,
					},
					accessPosturePath: {
						"/connected_apps/apps_present": collectortest.Absent,
						"/connected_apps/app_count":    collectortest.Absent,
					},
				},
			},
			{
				// Organizations denies ListAccounts, so whether
				// vendor-audit's and deploy's accounts are in the
				// organization is unknown, and so are the connected apps.
				Name:      "organization roster refused with an outside trust",
				Responses: orgAccountsDeniedResponses(),
				Expect: map[string]map[string]any{
					awsPath: {
						"/accounts/0/iam/organization_accounts_evaluated":    false,
						"/accounts/0/iam/roles/1/external_trust_account_ids": []any{"999988887777"},
						"/accounts/0/iam/roles/1/external_trust_in_org":      collectortest.Absent,
					},
					accessPosturePath: {
						"/connected_apps/apps_present": collectortest.Absent,
						"/connected_apps/app_count":    collectortest.Absent,
					},
				},
			},
			{
				// A trust run lists the roles for apps_present, and leaves
				// out the count and the role inventory.
				Name:      "connected apps at trust",
				Responses: kitResponses(),
				Config:    map[string]any{"level": "trust"},
				Expect: map[string]map[string]any{
					awsPath: {"/accounts/0/iam/roles": collectortest.Absent},
					accessPosturePath: {
						"/connected_apps/apps_present":               true,
						"/connected_apps/app_count":                  collectortest.Absent,
						"/credentials/unrestricted_pct":              50,
						"/credentials/unrestricted_credential_count": collectortest.Absent,
						"/credentials/write_access_pct":              100,
					},
				},
			},
			{
				Name:          "token rejected",
				ExpectFailure: componentsdk.CodeAuthFailed,
				Responses: []collectortest.Response{
					kitSignInResponses()[0],
					{
						Operation: "aws.sts.AssumeRoleWithWebIdentity", Method: http.MethodPost, URL: kitSTSURL, Status: http.StatusBadRequest, Header: xmlHeader(),
						Body: "<ErrorResponse><Error><Type>Sender</Type><Code>InvalidIdentityToken</Code><Message>Incorrect token audience</Message></Error><RequestId>kit</RequestId></ErrorResponse>",
					},
				},
			},
		},
		Required: []string{"github.id_token.get", "aws.sts.AssumeRoleWithWebIdentity", "aws.sts.GetCallerIdentity"},
		Semantics: append([]collectortest.Semantic{
			{
				Operation: "aws.guardduty.GetAdministratorAccount", Fault: "empty-object",
				Meaning: "the detector has no administrator account",
				Expect:  map[string]map[string]any{awsPath: {"/accounts/0/account_security/guardduty/finding_notification/administrator_account_id": nil}},
			},
			{
				Operation: "aws.ssoadmin.GetInlinePolicyForPermissionSet", Fault: "empty-object",
				Meaning: "the permission set has no inline policy",
				Expect:  map[string]map[string]any{awsPath: {"/accounts/0/identity_center/permission_sets/0/has_inline_policy": nil}},
			},
			{
				// The first call reads the organization trail's status.
				Operation: "aws.cloudtrail.GetTrailStatus", Fault: "403",
				Meaning:   "a member account is blocked from its organization's trail, which counts as coverage",
				Positions: []string{collectortest.PositionAll, collectortest.PositionFirst},
				Expect: map[string]map[string]any{awsPath: {
					"/accounts/0/account_security/cloudtrail/trails/0/is_logging":            true,
					"/accounts/0/account_security/cloudtrail/trails/0/trail_status_inferred": true,
				}},
			},
			// The calls read the app bucket's block, then the logs bucket's
			// for the bucket inventory, then the logs bucket's again for its
			// trails. The app bucket has no block of its own in the clean
			// scenario either.
			{
				Operation: "aws.s3.GetPublicAccessBlock", Fault: "404-no-public-access-block",
				Meaning:   "the bucket has no public access block of its own, so only the account's ACL flags apply",
				Positions: []string{collectortest.PositionAll},
				Expect: map[string]map[string]any{awsPath: {
					"/accounts/0/s3/public_access_blocked":                                  0,
					"/accounts/0/s3/public_access_block_unknown_count":                      0,
					"/accounts/0/s3/buckets/1/public_access_blocked":                        false,
					"/accounts/0/account_security/cloudtrail/trails/0/bucket_public_access": "not_blocked",
				}},
			},
			{
				Operation: "aws.s3.GetPublicAccessBlock", Fault: "404-no-public-access-block",
				Meaning:   "the bucket has no public access block of its own, so only the account's ACL flags apply",
				Positions: []string{collectortest.PositionMiddle},
				Expect: map[string]map[string]any{awsPath: {
					"/accounts/0/s3/public_access_blocked":                                  0,
					"/accounts/0/s3/buckets/1/public_access_blocked":                        false,
					"/accounts/0/account_security/cloudtrail/trails/0/bucket_public_access": "blocked",
				}},
			},
			{
				Operation: "aws.s3.GetPublicAccessBlock", Fault: "404-no-public-access-block",
				Meaning:   "the bucket has no public access block of its own, so only the account's ACL flags apply",
				Positions: []string{collectortest.PositionLast},
				Expect: map[string]map[string]any{awsPath: {
					"/accounts/0/s3/public_access_blocked":                                  50,
					"/accounts/0/s3/buckets/1/public_access_blocked":                        true,
					"/accounts/0/account_security/cloudtrail/trails/0/bucket_public_access": "not_blocked",
				}},
			},
			{
				Operation: "aws.s3control.GetPublicAccessBlock", Fault: "404-no-public-access-block",
				Meaning: "the account has no public access block, so each bucket's own block decides",
				Expect: map[string]map[string]any{awsPath: {
					"/accounts/0/s3/account_public_access_block_enabled": false,
					"/accounts/0/s3/public_access_blocked":               50,
					"/accounts/0/s3/buckets/1/public_access_blocked":     true,
				}},
			},
		}, append(emptyListSemantics(), iamAccessSemantics()...)...),
		Waivers:       kitWaivers(),
		Omissions:     kitOmissions(),
		Populations:   kitPopulations(),
		Operations:    kitOperations,
		Faults:        awsFaults(),
		GapOperations: true,
	}
}

// jsonListOperations are the JSON-protocol operations that answer with a
// list. A JSON-protocol operation that answers one object, or one item per ID
// it was given, stays off it, so {} still has to leave a gap there.
var jsonListOperations = []string{
	"aws.organizations.ListAccounts",
	"aws.lambda.ListFunctions",
	"aws.lambda.ListAliases",
	"aws.lambda.ListFunctionUrlConfigs",
	"aws.cloudwatchlogs.DescribeLogGroups",
	"aws.sesv2.ListConfigurationSets",
	"aws.sesv2.ListEmailIdentities",
	"aws.ecs.ListClusters",
	"aws.ecs.ListServices",
	"aws.applicationautoscaling.DescribeScalableTargets",
	"aws.applicationautoscaling.DescribeScalingPolicies",
	"aws.kms.ListAliases",
	"aws.kms.ListKeys",
	"aws.secretsmanager.ListSecrets",
	"aws.ssm.DescribeParameters",
	"aws.wafv2.ListWebACLs",
	"aws.wafv2.ListResourcesForWebACL",
	"aws.cloudtrail.DescribeTrails",
	"aws.configservice.DescribeConfigurationRecorders",
	"aws.configservice.DescribeConfigurationRecorderStatus",
	"aws.configservice.DescribeConfigRules",
	"aws.configservice.DescribeComplianceByConfigRule",
	"aws.configservice.DescribeConfigRuleEvaluationStatus",
	"aws.guardduty.ListDetectors",
	"aws.guardduty.ListFindings",
	"aws.eventbridge.ListRules",
	"aws.eventbridge.ListTargetsByRule",
	"aws.accessanalyzer.ListAnalyzers",
	"aws.accessanalyzer.ListFindings",
	"aws.securityhub.GetEnabledStandards",
	"aws.securityhub.ListEnabledProductsForImport",
	"aws.securityhub.GetFindings",
	"aws.inspector2.ListCoverageStatistics",
	"aws.inspector2.ListFindings",
	"aws.ssoadmin.ListInstances",
	"aws.identitystore.ListUsers",
	"aws.identitystore.ListGroups",
	"aws.identitystore.ListGroupMemberships",
	"aws.ssoadmin.ListPermissionSets",
	"aws.ssoadmin.ListAccountsForProvisionedPermissionSet",
	"aws.ssoadmin.ListManagedPoliciesInPermissionSet",
	"aws.ssoadmin.ListCustomerManagedPolicyReferencesInPermissionSet",
	"aws.ssoadmin.ListAccountAssignments",
}

// emptyListSemantics declares the empty-object fault an answer on each JSON
// list operation whose list AWS leaves out when it is empty. Where
// requiredFields requires the list, because AWS sends an empty one as [],
// {} fails the call and leaves a gap instead. XML services cannot parse {},
// so on theirs it stays a failure.
func emptyListSemantics() []collectortest.Semantic {
	required := aws.RequiredFields()
	out := make([]collectortest.Semantic, 0, len(jsonListOperations))
	for _, op := range jsonListOperations {
		if slices.ContainsFunc(required[op], func(f string) bool { return strings.Count(f, "/") == 1 }) {
			continue
		}
		out = append(out, collectortest.Semantic{
			Operation: op, Fault: "empty-object",
			Meaning: "AWS's JSON protocol omits empty lists, so {} answers none",
		})
	}
	return out
}

// iamAccessSemantics declares each failure of the one call for every IAM user
// and group an answer, since the collector then reads each on its own and
// leaves nothing out.
func iamAccessSemantics() []collectortest.Semantic {
	var out []collectortest.Semantic
	for _, fault := range []string{"401", "403", "404", "429", "500", "timeout", "reset", "truncated", "malformed", "empty-object", "400-throttled-query"} {
		out = append(out, collectortest.Semantic{
			Operation: iamAccessOperation, Fault: fault,
			Meaning: "the collector reads each IAM user and group on its own instead",
			Expect:  map[string]map[string]any{awsPath: kitUserAccessPins(), accessPosturePath: {"/admins/local_admin_count": 1, "/credentials/unrestricted_credential_count": 1}},
		})
	}
	return out
}

// kitUserAccessPins are the groups and policies of the kit account's IAM
// users, whichever calls read them.
func kitUserAccessPins() map[string]any {
	return map[string]any{
		"/accounts/0/iam/users/0/user_name":                "alice",
		"/accounts/0/iam/users/0/groups":                   []any{},
		"/accounts/0/iam/users/0/attached_policy_arns":     []any{kitAdminPolicy},
		"/accounts/0/iam/users/0/inline_policy_names":      []any{"office-network"},
		"/accounts/0/iam/users/0/permissions_boundary_arn": collectortest.Absent,
		"/accounts/0/iam/users/1/groups":                   []any{"developers"},
		"/accounts/0/iam/users/1/attached_policy_arns":     []any{},
		"/accounts/0/iam/users/1/inline_policy_names":      []any{},
		"/accounts/0/iam/users/2/groups":                   []any{"platform-admins"},
		"/accounts/0/iam/groups/0/group_name":              "developers",
		"/accounts/0/iam/groups/0/attached_policy_arns":    []any{kitReadOnlyPolicy},
		"/accounts/0/iam/groups/1/group_name":              "platform-admins",
		"/accounts/0/iam/groups/1/attached_policy_arns":    []any{kitAdminPolicy},
		"/accounts/0/iam/groups/1/inline_policy_names":     []any{"password-policy-needs-mfa"},
		"/accounts/0/iam/groups/2":                         collectortest.Absent,
	}
}

// awsFaults are AWS's own forms of failure: throttling sent as a 400 in the
// JSON protocols and in the Query protocols' two error layouts, and S3's
// SlowDown, each once (a retry clears it) and on every attempt. The 404s
// that say no public access block is configured are answers, which
// Semantics pins.
func awsFaults() []collectortest.Fault {
	jsonThrottle := `{"__type":"ThrottlingException","message":"Rate exceeded"}`
	queryThrottle := "<ErrorResponse><Error><Type>Sender</Type><Code>Throttling</Code><Message>Rate exceeded</Message></Error><RequestId>kit</RequestId></ErrorResponse>"
	ec2Throttle := "<Response><Errors><Error><Code>RequestLimitExceeded</Code><Message>Request limit exceeded.</Message></Error></Errors><RequestID>kit</RequestID></Response>"
	slowDown := "<Error><Code>SlowDown</Code><Message>Please reduce your request rate.</Message><RequestId>kit</RequestId></Error>"
	noBlock := "<Error><Code>NoSuchPublicAccessBlockConfiguration</Code><Message>The public access block configuration was not found</Message><RequestId>kit</RequestId></Error>"
	noAccountBlock := "<ErrorResponse><Error><Code>NoSuchPublicAccessBlockConfiguration</Code><Message>The public access block configuration was not found</Message></Error><RequestId>kit</RequestId></ErrorResponse>"
	xml := http.Header{"Content-Type": []string{"text/xml"}}
	jsonOps, queryOps, ec2Ops, s3Ops := operationsByProtocol()
	return []collectortest.Fault{
		withOperations(collectortest.StatusFault("400-throttled-json-once", http.StatusBadRequest, nil, jsonThrottle, "", true), jsonOps),
		withOperations(collectortest.StatusFault("400-throttled-json", http.StatusBadRequest, nil, jsonThrottle, componentsdk.CodeRateLimited, false), jsonOps),
		withOperations(collectortest.StatusFault("400-throttled-query-once", http.StatusBadRequest, xml, queryThrottle, "", true), queryOps),
		withOperations(collectortest.StatusFault("400-throttled-query", http.StatusBadRequest, xml, queryThrottle, componentsdk.CodeRateLimited, false), queryOps),
		withOperations(collectortest.StatusFault("400-throttled-ec2-once", http.StatusBadRequest, xml, ec2Throttle, "", true), ec2Ops),
		withOperations(collectortest.StatusFault("400-throttled-ec2", http.StatusBadRequest, xml, ec2Throttle, componentsdk.CodeRateLimited, false), ec2Ops),
		withOperations(collectortest.StatusFault("503-slowdown-once", http.StatusServiceUnavailable, xml, slowDown, "", true), s3Ops),
		withOperations(collectortest.StatusFault("503-slowdown", http.StatusServiceUnavailable, xml, slowDown, componentsdk.CodeRateLimited, false), s3Ops),
		withOperations(collectortest.StatusFault("404-no-public-access-block", http.StatusNotFound, xml, noBlock, "", false), []string{"aws.s3.GetPublicAccessBlock"}),
		withOperations(collectortest.StatusFault("404-no-public-access-block", http.StatusNotFound, xml, noAccountBlock, "", false), []string{"aws.s3control.GetPublicAccessBlock"}),
	}
}

func withOperations(f collectortest.Fault, ops []string) collectortest.Fault {
	f.Operations = ops
	return f
}

// operationsByProtocol sorts the kit's AWS operations by the error layout
// they answer with. CloudFront and S3 Control wrap their XML errors the way
// the Query protocol does. CloudWatch answers in CBOR and gets only the
// built-in faults.
func operationsByProtocol() (jsonOps, queryOps, ec2Ops, s3Ops []string) {
	query := map[string]bool{"iam": true, "sts": true, "rds": true, "elasticloadbalancingv2": true, "autoscaling": true, "sns": true, "cloudfront": true, "s3control": true}
	for _, op := range kitOperations {
		parts := strings.Split(op, ".")
		if parts[0] != "aws" {
			continue
		}
		switch service := parts[1]; {
		case service == "ec2":
			ec2Ops = append(ec2Ops, op)
		case query[service]:
			queryOps = append(queryOps, op)
		case service == "s3":
			s3Ops = append(s3Ops, op)
		case service == "cloudwatch":
		default:
			jsonOps = append(jsonOps, op)
		}
	}
	return jsonOps, queryOps, ec2Ops, s3Ops
}

func TestCollectorKit(t *testing.T) {
	isolateAWSEnvironment(t)
	s := kitSuite()
	s.Scenarios = append(s.Scenarios, kitRecordings(t, "aws")...)
	collectortest.Run(t, s)
}

// kitMarkers are the read-status markers under an account's entry that
// change under the fault matrix: whether a source was read, its error code,
// and counts of items that could not be read. The detailed artifact keeps
// them for readers of earlier versions, while the values they describe are
// left out with gaps.
var kitMarkers = []string{
	"account_security/access_analyzer/analyzers/0/findings_unresolved",
	"account_security/access_analyzer/analyzers_with_unresolved_findings_count",
	"account_security/access_analyzer/regions_evaluated_count",
	"account_security/access_analyzer/regions_unresolved_count",
	"account_security/cloudtrail/trail_buckets_public_access_unknown_count",
	"account_security/cloudtrail/trail_buckets_retention_unknown_count",
	"account_security/cloudtrail/trail_listing_error_code",
	"account_security/cloudtrail/trail_listing_evaluated",
	"account_security/cloudtrail/trail_status_evaluated_count",
	"account_security/cloudtrail/trail_status_unknown_count",
	"account_security/cloudtrail/trails/0/trail_status_error_code",
	"account_security/cloudtrail/trails/0/trail_status_evaluated",
	"account_security/cloudtrail/trails/1/trail_status_error_code",
	"account_security/cloudtrail/trails/1/trail_status_evaluated",
	"account_security/guardduty/finding_notification/detector_regions_evaluated_count",
	"account_security/guardduty/finding_notification/detector_regions_unresolved_count",
	"account_security/guardduty/finding_notification/topics_unresolved_count",
	"account_security/inspector/status_error_code",
	"account_security/inspector/status_evaluated",
	"cloudfront/distributions_error_code",
	"cloudfront/distributions_evaluated",
	"ecs/scaling_unresolved_service_count",
	"ecs/services/0/scaling_unresolved",
	"iam/credential_report_error_code",
	"iam/credential_report_evaluated",
	"iam/organization_accounts_error_code",
	"iam/organization_accounts_evaluated",
	"iam/password_policy_error_code",
	"iam/password_policy_evaluated",
	"iam/root_organizations_features_error_code",
	"iam/root_organizations_features_evaluated",
	"identity_center/assignments_evaluated",
	"load_balancers/listeners_unresolved_count",
	"load_balancers/load_balancers/0/listeners_unresolved",
	"load_balancers/target_group_listing_failed_region_count",
	"monitoring/topics_unresolved_count",
	"network/vpcs/0/flow_logs_error_code",
	"network/vpcs/0/flow_logs_evaluated",
	"rds/backup_alerting_topics_unresolved_count",
	"rds/db_port_ingress_unevaluated_count",
	"rds/dml_logging_unknown_count",
	"rds/event_subscriptions_unresolved_region_count",
	"rds/instances/0/db_port_ingress_evaluated",
	"s3/account_public_access_block_evaluated",
	"s3/bucket_listing_error_code",
	"s3/bucket_listing_evaluated",
	"s3/buckets/0/default_encryption_error_code",
	"s3/buckets/0/default_encryption_evaluated",
	"s3/buckets/1/default_encryption_error_code",
	"s3/buckets/1/default_encryption_evaluated",
	"s3/default_encryption_evaluated_count",
	"s3/default_encryption_inferred_count",
	"s3/default_encryption_unknown_count",
	"s3/public_access_block_unknown_count",
	"s3/tls_enforcement_unknown_bucket_count",
	"ses/configuration_sets/0/unresolved",
	"ses/configuration_sets_unresolved_count",
	"ses/identities/0/unresolved",
	"ses/identities_unresolved_count",
	"stored_images/image_exposure_unknown",
	"stored_images/snapshot_exposure_unknown",
	"waf/cloudfront_scope_evaluated",
	"waf/regions_evaluated_count",
	"waf/web_acls/0/logging_evaluated",
	"waf/web_acls/1/logging_evaluated",
}

// kitWaiverExpires is when the suite's waivers lapse and are read again.
const kitWaiverExpires = "2027-12-11"

// kitWaivers are the sign-in calls, whose answers change no value, and what
// may change under a fault without a gap: the read-status markers and the
// diagnostics block's warnings.
func kitWaivers() []collectortest.Waiver {
	const signIn = "This call is the run's sign-in. Its answer decides only whether the run starts and which credentials later calls sign with, so no value in the artifacts changes with it."
	out := []collectortest.Waiver{
		{Check: collectortest.WaiveInsensitive, Subject: "github.id_token.get", Reason: signIn, Expires: kitWaiverExpires},
		{Check: collectortest.WaiveInsensitive, Subject: "aws.sts.AssumeRoleWithWebIdentity", Reason: signIn, Expires: kitWaiverExpires},
		{Check: collectortest.WaiveIgnore, Subject: awsPath + " /diagnostics", Reason: "The diagnostics repeat the run's gaps in text, so a fault changes them as it should.", Expires: kitWaiverExpires},
	}
	for _, m := range kitMarkers {
		out = append(out, collectortest.Waiver{Check: collectortest.WaiveIgnore, Subject: awsPath + " /accounts/0/" + m, Reason: "This marker says whether a read succeeded, so a fault on the read changes it as it should, next to the gap the fault leaves.", Expires: kitWaiverExpires})
	}
	return out
}

// kitRecordings loads the scenarios TestRecord in record_test.go records
// from sandboxes, with the answers kitUnrecorded adds, and logs each one not
// recorded yet.
func kitRecordings(t *testing.T, names ...string) []collectortest.Scenario {
	t.Helper()
	var out []collectortest.Scenario
	for _, name := range names {
		path := filepath.Join("testdata", "recordings", name+".json")
		sc, err := collectortest.LoadScenario(path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			t.Logf("no recording at %s yet", path)
		case err != nil:
			t.Fatal(err)
		default:
			for _, r := range kitUnrecorded[name] {
				if slices.ContainsFunc(sc.Responses, func(recorded collectortest.Response) bool { return recorded.Operation == r.Operation }) {
					t.Errorf("%s now records %s, so kitUnrecorded need not answer it", path, r.Operation)
				}
			}
			sc.Responses = append(sc.Responses, kitUnrecorded[name]...)
			out = append(out, sc)
		}
	}
	return out
}

// kitUnrecorded answers, by recording, the calls a collector change made
// after the recording was. The aws sandbox's recording predates the reads of
// the IAM users' groups and policies, so these answer them as
// terraform/iam.tf in epack-collector-sandboxes sets them: the four users
// attach no policy, have no inline one, and belong to the no-access group,
// whose inline deny-all policy denies every action. Users 1 and 2 hold the
// access keys, and no user has a permissions boundary. The sandbox's next
// recording holds them, once bootstrap/aws/collector_policy.tf grants the
// reads.
var kitUnrecorded = map[string][]collectortest.Response{
	"aws": func() []collectortest.Response {
		const group = "epack-sandbox-no-access"
		var out []collectortest.Response
		for _, user := range []string{"epack-sandbox-1-mfa-new-key", "epack-sandbox-2-no-mfa-old-key", "epack-sandbox-3-mfa-no-key", "epack-sandbox-4-no-mfa-no-key"} {
			out = append(out, attachedUserPolicies(user), inlineUserPolicies(user), groupsForUser(user, group), iamUser(user, ""))
		}
		return withIAMAccess(append(out, attachedGroupPolicies(group), inlineGroupPolicies(group, "deny-all"), groupPolicyDocument(group, "deny-all",
			`{"Version":"2012-10-17","Statement":[{"Sid":"SandboxUsersCannotActOnAnything","Effect":"Deny","Action":"*","Resource":"*"}]}`)))
	}(),
}

// kitAccessPins are the clean run's access-posture values. alice, bob, and
// carol are the IAM users. alice and bob have console passwords and MFA,
// so they are members, with Identity Center's two users. carol has only an
// access key, so she is a credential. alice is the IAM admin. Identity
// Center has users, so the admin count and the inactive members are left
// out. Two access keys are active, and carol's is overdue for rotation.
// Both keys can write. carol's has full access through platform-admins,
// whose deny without MFA never applies to an access key, so it is
// unrestricted. alice's own policy denies every request from outside the
// office's addresses, so hers is limited to them.
// vendor-audit's account is outside the organization, so it is the one
// connected app. deploy's account is in it, and the collector's role
// trusts the account's own OIDC provider.
func kitAccessPins() map[string]any {
	return map[string]any{
		"/sign_in/sso_configured":                        true,
		"/members/members_present":                       true,
		"/members/member_count":                          4,
		"/members/sso_member_count":                      2,
		"/members/sso_coverage_pct":                      50,
		"/members/local_members_present":                 true,
		"/members/local_member_count":                    2,
		"/members/local_mfa_member_count":                2,
		"/members/local_mfa_coverage_pct":                100,
		"/members/inactive_member_count":                 collectortest.Absent,
		"/members/inactive_pct":                          collectortest.Absent,
		"/admins/admins_present":                         true,
		"/admins/admin_count":                            collectortest.Absent,
		"/admins/admin_share_pct":                        collectortest.Absent,
		"/admins/local_admins_present":                   true,
		"/admins/local_admin_count":                      1,
		"/admins/local_mfa_admin_count":                  1,
		"/admins/local_admin_mfa_coverage_pct":           100,
		"/root/root_accounts_present":                    true,
		"/root/root_account_count":                       1,
		"/root/root_mfa_coverage_pct":                    100,
		"/root/root_access_keys_present":                 false,
		"/credentials/credentials_present":               true,
		"/credentials/credential_count":                  2,
		"/credentials/never_expiring_pct":                100,
		"/credentials/unused_pct":                        0,
		"/credentials/rotation_overdue_credential_count": 1,
		"/credentials/rotation_overdue_pct":              50,
		"/credentials/unrestricted_credential_count":     1,
		"/credentials/unrestricted_pct":                  50,
		"/credentials/write_access_credential_count":     2,
		"/credentials/write_access_pct":                  100,
		"/scopes/0/credentials/unrestricted_pct":         50,
		"/scopes/0/credentials/write_access_pct":         100,
		"/connected_apps/apps_present":                   true,
		"/connected_apps/app_count":                      1,
		"/scopes/0/id":                                   kitAccountID,
		"/scopes/0/connected_apps":                       collectortest.Absent,
		"/scopes/0/name":                                 "northwind-prod",
		"/scopes/0/kind":                                 "account",
		"/scopes/0/members/member_count":                 2,
		"/scopes/0/members/sso_coverage_pct":             0,
		"/scopes/0/admins/admin_count":                   1,
		"/scopes/0/members/local_member_count":           2,
		"/scopes/0/admins/local_admin_mfa_coverage_pct":  100,
		"/scopes/0/members/sso_member_count":             0,
		"/scopes/1":                                      collectortest.Absent,
	}
}

// kitVulnPins are the clean run's vuln-scanning values. The instance has a
// critical and a high finding, both overdue, and a low one. One of the two
// ECR images is scanned and has a medium finding, and the function has a
// high finding that is not overdue.
func kitVulnPins() map[string]any {
	return map[string]any{
		"/provider":                                "aws",
		"/scanners/0/scanner":                      "inspector",
		"/scanners/0/category":                     "hosts",
		"/scanners/0/enabled":                      true,
		"/scanners/0/resource_count":               1,
		"/scanners/0/scanned_resource_count":       1,
		"/scanners/0/coverage_pct":                 100,
		"/scanners/0/open_critical_present":        true,
		"/scanners/0/open_high_present":            true,
		"/scanners/0/overdue_present":              true,
		"/scanners/0/open_critical_count":          1,
		"/scanners/0/open_high_count":              1,
		"/scanners/0/open_medium_count":            0,
		"/scanners/0/open_low_count":               1,
		"/scanners/0/overdue_critical_count":       1,
		"/scanners/0/overdue_high_count":           1,
		"/scanners/1/category":                     "containers",
		"/scanners/1/resource_count":               2,
		"/scanners/1/scanned_resource_count":       1,
		"/scanners/1/coverage_pct":                 50,
		"/scanners/1/open_critical_present":        false,
		"/scanners/1/open_medium_count":            1,
		"/scanners/2/category":                     "functions",
		"/scanners/2/coverage_pct":                 100,
		"/scanners/2/open_high_present":            true,
		"/scanners/2/overdue_present":              false,
		"/scanners/3":                              collectortest.Absent,
		"/scopes/0/id":                             kitAccountID,
		"/scopes/0/scanners/0/open_critical_count": 1,
		"/scopes/1":                                collectortest.Absent,
	}
}

package collector

import "github.com/locktivity/epack/componentsdk/collectortest"

var kitOmissionsIdentity = []collectortest.Omission{
	{
		Operation: "aws.iam.GetAccountPasswordPolicy",
		Field:     "/GetAccountPasswordPolicyResponse/GetAccountPasswordPolicyResult/PasswordPolicy/MaxPasswordAge",
		Reason:    "AWS leaves MaxPasswordAge out of a password policy that sets no maximum age, which means passwords never expire. https://docs.aws.amazon.com/IAM/latest/APIReference/API_UpdateAccountPasswordPolicy.html",
	},
	{
		Operation: "aws.iam.GetAccountPasswordPolicy",
		Field:     "/GetAccountPasswordPolicyResponse/GetAccountPasswordPolicyResult/PasswordPolicy/PasswordReusePrevention",
		Reason:    "AWS leaves PasswordReusePrevention out of a password policy that sets none, which means users are not prevented from reusing previous passwords. https://docs.aws.amazon.com/IAM/latest/APIReference/API_UpdateAccountPasswordPolicy.html",
	},
	{
		Operation: "aws.secretsmanager.ListSecrets",
		Field:     "/SecretList/*/KmsKeyId",
		Reason:    "AWS leaves KmsKeyId out of a secret encrypted with the AWS managed key aws/secretsmanager. https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_SecretListEntry.html",
	},
	{
		Operation: "aws.secretsmanager.ListSecrets",
		Field:     "/SecretList/*/RotationEnabled",
		Reason:    "AWS returns null for RotationEnabled when the secret has never been configured for rotation, so rotation is off. https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_DescribeSecret.html",
	},
	{
		Operation: "aws.secretsmanager.ListSecrets",
		Field:     "/SecretList/*/RotationRules/AutomaticallyAfterDays",
		Reason:    "AWS calculates AutomaticallyAfterDays from the rotation schedule after each successful rotation, so a secret scheduled with a ScheduleExpression that has not rotated yet has no day count. https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_RotationRulesType.html",
	},
	{
		Operation: "aws.ssm.DescribeParameters",
		Field:     "/Parameters/*/KeyId",
		Reason:    "AWS leaves KeyId out of a String or StringList parameter, since the KMS key applies to SecureString parameters only. https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_ParameterMetadata.html",
	},
	{
		Operation: "aws.ssoadmin.GetInlinePolicyForPermissionSet",
		Field:     "/InlinePolicy",
		Reason:    "AWS returns no inline policy text for a permission set that has no inline policy. https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_GetInlinePolicyForPermissionSet.html",
	},
}

var kitPopulationsIdentity = []collectortest.Population{
	{Operation: "aws.accessanalyzer.ListAnalyzers", List: "/analyzers", Reason: "A region with no analyzers answers with an empty analyzers list."},
	{Operation: "aws.accessanalyzer.ListFindings", List: "/findings", Reason: "An analyzer with no findings answers with an empty findings list."},
	{Operation: "aws.iam.ListAttachedGroupPolicies", List: "/ListAttachedGroupPoliciesResponse/ListAttachedGroupPoliciesResult/AttachedPolicies", Reason: "A group with no managed policies attached answers with an empty AttachedPolicies list."},
	{Operation: "aws.iam.ListAttachedUserPolicies", List: "/ListAttachedUserPoliciesResponse/ListAttachedUserPoliciesResult/AttachedPolicies", Reason: "A user with no managed policies attached answers with an empty AttachedPolicies list."},
	{Operation: "aws.iam.ListGroupsForUser", List: "/ListGroupsForUserResponse/ListGroupsForUserResult/Groups", Reason: "A user in no group answers with an empty Groups list."},
	{Operation: "aws.iam.ListMFADevices", List: "/ListMFADevicesResponse/ListMFADevicesResult/MFADevices", Reason: "A user with no MFA device answers with an empty MFADevices list."},
	{Operation: "aws.iam.ListOrganizationsFeatures", List: "/ListOrganizationsFeaturesResponse/ListOrganizationsFeaturesResult/EnabledFeatures", Reason: "An organization with no centralized root access feature turned on answers with an empty EnabledFeatures list."},
	{Operation: "aws.iam.ListRoles", List: "/ListRolesResponse/ListRolesResult/Roles", Reason: "An account with no roles under the path asked for answers with an empty Roles list."},
	{Operation: "aws.iam.ListUserPolicies", List: "/ListUserPoliciesResponse/ListUserPoliciesResult/PolicyNames", Reason: "A user with no inline policies answers with an empty PolicyNames list."},
	{Operation: "aws.identitystore.ListGroupMemberships", List: "/GroupMemberships", Reason: "A group with no members answers with an empty GroupMemberships list."},
	{Operation: "aws.identitystore.ListGroups", List: "/Groups", Reason: "An identity store with no groups answers with an empty Groups list."},
	{Operation: "aws.identitystore.ListUsers", List: "/Users", Reason: "An identity store with no users answers with an empty Users list."},
	{Operation: "aws.kms.ListKeys", List: "/Keys", Reason: "A region with no KMS keys answers with an empty Keys list."},
	{Operation: "aws.secretsmanager.ListSecrets", List: "/SecretList", Reason: "A region with no secrets answers with an empty SecretList."},
	{Operation: "aws.ssm.DescribeParameters", List: "/Parameters", Reason: "A region with no parameters answers with an empty Parameters list."},
	{Operation: "aws.ssoadmin.ListAccountsForProvisionedPermissionSet", List: "/AccountIds", Reason: "A permission set provisioned to no account answers with an empty AccountIds list."},
	{Operation: "aws.ssoadmin.ListCustomerManagedPolicyReferencesInPermissionSet", List: "/CustomerManagedPolicyReferences", Reason: "A permission set with no customer managed policies attached answers with an empty list."},
	{Operation: "aws.ssoadmin.ListInstances", List: "/Instances", Reason: "A region with no IAM Identity Center instance answers with an empty Instances list."},
	{Operation: "aws.ssoadmin.ListManagedPoliciesInPermissionSet", List: "/AttachedManagedPolicies", Reason: "A permission set with no AWS managed policies attached answers with an empty AttachedManagedPolicies list."},
	{Operation: "aws.ssoadmin.ListPermissionSets", List: "/PermissionSets", Reason: "An instance with no permission sets answers with an empty PermissionSets list."},
}

package aws

// requiredIdentity lists the fields the IAM, IAM Identity Center,
// Organizations, IAM Access Analyzer, KMS, Secrets Manager and Systems
// Manager calls must hold, as requiredFields describes them.
var requiredIdentity = map[string][]string{
	"aws.accessanalyzer.ListAnalyzers": {"/analyzers", "/analyzers/*/status"},
	"aws.accessanalyzer.ListFindings":  {"/findings", "/findings/*/status"},
	"aws.iam.GetAccountPasswordPolicy": {
		"/GetAccountPasswordPolicyResponse/GetAccountPasswordPolicyResult/PasswordPolicy/AllowUsersToChangePassword",
		"/GetAccountPasswordPolicyResponse/GetAccountPasswordPolicyResult/PasswordPolicy/ExpirePasswords",
		"/GetAccountPasswordPolicyResponse/GetAccountPasswordPolicyResult/PasswordPolicy/MinimumPasswordLength",
		"/GetAccountPasswordPolicyResponse/GetAccountPasswordPolicyResult/PasswordPolicy/RequireLowercaseCharacters",
		"/GetAccountPasswordPolicyResponse/GetAccountPasswordPolicyResult/PasswordPolicy/RequireNumbers",
		"/GetAccountPasswordPolicyResponse/GetAccountPasswordPolicyResult/PasswordPolicy/RequireSymbols",
		"/GetAccountPasswordPolicyResponse/GetAccountPasswordPolicyResult/PasswordPolicy/RequireUppercaseCharacters",
	},
	"aws.iam.GetAccountSummary":         {"/GetAccountSummaryResponse/GetAccountSummaryResult/SummaryMap/entry"},
	"aws.iam.ListAttachedGroupPolicies": {"/ListAttachedGroupPoliciesResponse/ListAttachedGroupPoliciesResult/AttachedPolicies"},
	"aws.iam.ListAttachedUserPolicies":  {"/ListAttachedUserPoliciesResponse/ListAttachedUserPoliciesResult/AttachedPolicies"},
	"aws.iam.ListGroupsForUser":         {"/ListGroupsForUserResponse/ListGroupsForUserResult/Groups"},
	"aws.iam.ListMFADevices": {
		"/ListMFADevicesResponse/ListMFADevicesResult/MFADevices",
		"/ListMFADevicesResponse/ListMFADevicesResult/MFADevices/member/SerialNumber",
	},
	"aws.iam.ListOrganizationsFeatures": {"/ListOrganizationsFeaturesResponse/ListOrganizationsFeaturesResult/EnabledFeatures"},
	"aws.iam.ListRoles": {
		"/ListRolesResponse/ListRolesResult/Roles",
		"/ListRolesResponse/ListRolesResult/Roles/member/AssumeRolePolicyDocument",
	},
	"aws.iam.ListUserPolicies":                                        {"/ListUserPoliciesResponse/ListUserPoliciesResult/PolicyNames"},
	"aws.identitystore.ListGroupMemberships":                          {"/GroupMemberships", "/GroupMemberships/*/MemberId", "/GroupMemberships/*/MemberId/UserId"},
	"aws.identitystore.ListGroups":                                    {"/Groups"},
	"aws.identitystore.ListUsers":                                     {"/Users"},
	"aws.kms.DescribeKey":                                             {"/KeyMetadata/KeyManager", "/KeyMetadata/KeySpec", "/KeyMetadata/Origin"},
	"aws.kms.GetKeyRotationStatus":                                    {"/KeyRotationEnabled"},
	"aws.kms.ListKeys":                                                {"/Keys"},
	"aws.organizations.ListAccounts":                                  {"/Accounts", "/Accounts/*/Id"},
	"aws.secretsmanager.ListSecrets":                                  {"/SecretList"},
	"aws.ssm.DescribeParameters":                                      {"/Parameters", "/Parameters/*/Type", "/Parameters/*/Version"},
	"aws.ssoadmin.ListAccountsForProvisionedPermissionSet":            {"/AccountIds"},
	"aws.ssoadmin.ListCustomerManagedPolicyReferencesInPermissionSet": {"/CustomerManagedPolicyReferences"},
	"aws.ssoadmin.ListInstances":                                      {"/Instances", "/Instances/*/Status"},
	"aws.ssoadmin.ListManagedPoliciesInPermissionSet":                 {"/AttachedManagedPolicies"},
	"aws.ssoadmin.ListPermissionSets":                                 {"/PermissionSets"},
}

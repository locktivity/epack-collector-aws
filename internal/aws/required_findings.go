package aws

// requiredFindings lists the fields the Inspector, Security Hub, GuardDuty,
// SES, EventBridge and SNS calls must hold, as requiredFields describes
// them.
var requiredFindings = map[string][]string{
	"aws.eventbridge.ListTargetsByRule": {"/Targets/*/Arn"},
	"aws.guardduty.GetDetector":         {"/features", "/features/*/name", "/features/*/status"},
	"aws.guardduty.GetFindings":         {"/findings/*/severity"},
	"aws.guardduty.ListDetectors":       {"/detectorIds"},
	"aws.guardduty.ListFindings":        {"/findingIds"},
	"aws.inspector2.BatchGetAccountStatus": {
		"/accounts/*/state/status",
		"/accounts/*/resourceState",
		"/accounts/*/resourceState/ec2",
		"/accounts/*/resourceState/ecr",
		"/accounts/*/resourceState/ec2/status",
		"/accounts/*/resourceState/ecr/status",
		"/accounts/*/resourceState/lambda/status",
	},
	"aws.inspector2.ListCoverageStatistics": {"/countsByGroup/*/count", "/countsByGroup/*/groupKey"},
	"aws.inspector2.ListFindings":           {"/findings", "/findings/*/awsAccountId", "/findings/*/severity", "/findings/*/status", "/findings/*/resources", "/findings/*/resources/*/type"},
	"aws.securityhub.GetEnabledStandards":   {"/StandardsSubscriptions", "/StandardsSubscriptions/*/StandardsArn"},
	"aws.securityhub.GetFindings": {
		"/Findings",
		"/Findings/*/AwsAccountId",
		"/Findings/*/Compliance/Status",
		"/Findings/*/Resources",
		"/Findings/*/Resources/*/Id",
		"/Findings/*/Resources/*/Type",
	},
	"aws.securityhub.ListEnabledProductsForImport": {"/ProductSubscriptions"},
	"aws.sesv2.ListConfigurationSets":              {"/ConfigurationSets"},
	"aws.sesv2.ListEmailIdentities":                {"/EmailIdentities", "/EmailIdentities/*/IdentityName", "/EmailIdentities/*/SendingEnabled"},
	"aws.sns.ListSubscriptionsByTopic": {
		"/ListSubscriptionsByTopicResponse/ListSubscriptionsByTopicResult/Subscriptions",
		"/ListSubscriptionsByTopicResponse/ListSubscriptionsByTopicResult/Subscriptions/member/Protocol",
	},
}

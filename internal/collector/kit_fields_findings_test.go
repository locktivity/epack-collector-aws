package collector

import "github.com/locktivity/epack/componentsdk/collectortest"

var kitOmissionsFindings = []collectortest.Omission{
	{
		Operation: "aws.eventbridge.ListRules",
		Field:     "/Rules/*/EventPattern",
		Reason:    "AWS leaves EventPattern out of a rule that runs on a schedule, since a rule needs an event pattern or a schedule expression. Such a rule selects no GuardDuty findings. https://docs.aws.amazon.com/eventbridge/latest/APIReference/API_PutRule.html",
	},
	{
		Operation: "aws.eventbridge.ListTargetsByRule",
		Field:     "/Targets",
		Reason:    "The API reference gives Targets a minimum of 1 item, so a rule with no targets answers without the list. Such a rule sends findings nowhere. https://docs.aws.amazon.com/eventbridge/latest/APIReference/API_ListTargetsByRule.html",
	},
	{
		Operation: "aws.inspector2.BatchGetAccountStatus",
		Field:     "/accounts/*/resourceState/lambda",
		Reason:    "The API reference marks lambda optional in ResourceState, unlike ec2 and ecr, which are always sent. An account with no lambda state has no Lambda scanning turned on. https://docs.aws.amazon.com/inspector/v2/APIReference/API_ResourceState.html",
	},
	{
		Operation: "aws.inspector2.ListCoverageStatistics",
		Field:     "/countsByGroup",
		Reason:    "The API reference gives countsByGroup a minimum of 1 item, so an answer with no covered resources leaves it out. https://docs.aws.amazon.com/inspector/v2/APIReference/API_ListCoverageStatistics.html",
	},
	{
		Operation: "aws.securityhub.GetFindings",
		Field:     "/Findings/*/Compliance",
		Reason:    "Security Hub sets Compliance on control findings. A finding without it, such as one imported from Inspector, has no control status to count. https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_AwsSecurityFinding.html",
	},
	{
		Operation: "aws.sesv2.GetConfigurationSet",
		Field:     "/DeliveryOptions/TlsPolicy",
		Reason:    "A configuration set with no TLS policy uses the SES default, opportunistic TLS, the same as OPTIONAL. https://docs.aws.amazon.com/ses/latest/dg/security-protocols.html",
	},
	{
		Operation: "aws.sesv2.GetEmailIdentity",
		Field:     "/ConfigurationSetName",
		Reason:    "AWS leaves ConfigurationSetName out of an identity that has no default configuration set, so its mail uses the SES defaults. https://docs.aws.amazon.com/ses/latest/APIReference-V2/API_GetEmailIdentity.html",
	},
}

var kitPopulationsFindings = []collectortest.Population{
	{
		Operation: "aws.eventbridge.ListRules",
		List:      "/Rules",
		Reason:    "An empty Rules list means the region's default event bus has no rules, so none routes GuardDuty findings.",
	},
	{
		Operation: "aws.eventbridge.ListTargetsByRule",
		List:      "/Targets",
		Reason:    "An empty Targets list means the rule has no targets, so it sends findings nowhere.",
	},
	{
		Operation: "aws.guardduty.GetDetector",
		List:      "/features",
		Reason:    "GuardDuty lists the features enabled for the detector, so an empty list means none is enabled. https://docs.aws.amazon.com/guardduty/latest/APIReference/API_GetDetector.html",
	},
	{
		Operation: "aws.guardduty.ListDetectors",
		List:      "/detectorIds",
		Reason:    "An empty detectorIds list means GuardDuty has no detector in the region, so it is off there.",
	},
	{
		Operation: "aws.guardduty.ListFindings",
		List:      "/findingIds",
		Reason:    "An empty findingIds list means no finding matches the criteria.",
	},
	{
		Operation: "aws.inspector2.ListCoverageStatistics",
		List:      "/countsByGroup",
		Reason:    "An empty countsByGroup list means Inspector covers no resources that match the filter.",
	},
	{
		Operation: "aws.inspector2.ListFindings",
		List:      "/findings",
		Reason:    "An empty findings list means the account has no active findings that match the filter.",
	},
	{
		Operation: "aws.securityhub.GetEnabledStandards",
		List:      "/StandardsSubscriptions",
		Reason:    "An empty StandardsSubscriptions list means no standard is enabled.",
	},
	{
		Operation: "aws.securityhub.GetFindings",
		List:      "/Findings",
		Reason:    "An empty Findings list means no finding matches the filters.",
	},
	{
		Operation: "aws.securityhub.ListEnabledProductsForImport",
		List:      "/ProductSubscriptions",
		Reason:    "An empty ProductSubscriptions list means no product integration is enabled.",
	},
	{
		Operation: "aws.sesv2.ListConfigurationSets",
		List:      "/ConfigurationSets",
		Reason:    "An empty ConfigurationSets list means the region has no configuration sets.",
	},
	{
		Operation: "aws.sesv2.ListEmailIdentities",
		List:      "/EmailIdentities",
		Reason:    "An empty EmailIdentities list means the region has no sending identities.",
	},
	{
		Operation: "aws.sns.ListSubscriptionsByTopic",
		List:      "/ListSubscriptionsByTopicResponse/ListSubscriptionsByTopicResult/Subscriptions",
		Reason:    "An empty Subscriptions list means the topic has no subscribers, so it reaches no one.",
	},
}

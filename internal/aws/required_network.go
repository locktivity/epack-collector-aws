package aws

// requiredNetwork lists the fields the Elastic Load Balancing, WAF,
// CloudFront and Lambda calls must hold, as requiredFields describes them.
var requiredNetwork = map[string][]string{
	"aws.cloudfront.ListDistributions": {
		"/DistributionList/Items/DistributionSummary",
		"/DistributionList/Items/DistributionSummary/Enabled",
		"/DistributionList/Items/DistributionSummary/WebACLId",
		"/DistributionList/Items/DistributionSummary/ViewerCertificate",
		"/DistributionList/Items/DistributionSummary/ViewerCertificate/MinimumProtocolVersion",
		"/DistributionList/Items/DistributionSummary/Origins/Items/Origin",
		"/DistributionList/Items/DistributionSummary/Origins/Items/Origin/CustomOriginConfig/OriginProtocolPolicy",
	},
	"aws.elasticloadbalancingv2.DescribeListeners": {
		"/DescribeListenersResponse/DescribeListenersResult/Listeners",
		"/DescribeListenersResponse/DescribeListenersResult/Listeners/member/DefaultActions/member",
		"/DescribeListenersResponse/DescribeListenersResult/Listeners/member/DefaultActions/member/Type",
	},
	"aws.elasticloadbalancingv2.DescribeLoadBalancers": {
		"/DescribeLoadBalancersResponse/DescribeLoadBalancersResult/LoadBalancers",
		"/DescribeLoadBalancersResponse/DescribeLoadBalancersResult/LoadBalancers/member/AvailabilityZones",
		"/DescribeLoadBalancersResponse/DescribeLoadBalancersResult/LoadBalancers/member/AvailabilityZones/member",
		"/DescribeLoadBalancersResponse/DescribeLoadBalancersResult/LoadBalancers/member/Scheme",
		"/DescribeLoadBalancersResponse/DescribeLoadBalancersResult/LoadBalancers/member/Type",
	},
	"aws.elasticloadbalancingv2.DescribeTargetGroups": {
		"/DescribeTargetGroupsResponse/DescribeTargetGroupsResult/TargetGroups",
		"/DescribeTargetGroupsResponse/DescribeTargetGroupsResult/TargetGroups/member/HealthCheckIntervalSeconds",
		"/DescribeTargetGroupsResponse/DescribeTargetGroupsResult/TargetGroups/member/HealthyThresholdCount",
		"/DescribeTargetGroupsResponse/DescribeTargetGroupsResult/TargetGroups/member/UnhealthyThresholdCount",
	},
	"aws.lambda.ListAliases": {
		"/Aliases/*/Name",
	},
	"aws.lambda.ListFunctionUrlConfigs": {
		"/FunctionUrlConfigs/*/AuthType",
	},
	"aws.lambda.ListFunctions": {
		"/Functions/*/CodeSize",
		"/Functions/*/FunctionName",
		"/Functions/*/MemorySize",
		"/Functions/*/Timeout",
	},
	"aws.wafv2.GetLoggingConfiguration": {
		"/LoggingConfiguration/LogDestinationConfigs",
	},
	"aws.wafv2.GetWebACL": {
		"/WebACL/Rules/*/Priority",
		"/WebACL/Rules/*/Statement",
		"/WebACL/Rules/*/Statement/RateBasedStatement/Limit",
		"/WebACL/Rules/*/Statement/RuleGroupReferenceStatement/ARN",
	},
	"aws.wafv2.ListWebACLs": {
		"/WebACLs/*/ARN",
	},
}

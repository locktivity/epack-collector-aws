package collector

import "github.com/locktivity/epack/componentsdk/collectortest"

var kitOmissionsNetwork = []collectortest.Omission{
	{
		Operation: "aws.cloudfront.ListDistributions",
		Field:     "/DistributionList/Items/DistributionSummary/Origins/Items/Origin/S3OriginConfig",
		Reason:    "CloudFront sends S3OriginConfig only for an S3 REST origin, and a custom or VPC origin carries its own config instead. https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_Origin.html",
	},
	{
		Operation: "aws.cloudfront.ListDistributions",
		Field:     "/DistributionList/Items/DistributionSummary/Origins/Items/Origin/CustomOriginConfig",
		Reason:    "CloudFront sends CustomOriginConfig only for a custom origin, such as a web server or an S3 website endpoint, and an S3 REST or VPC origin carries its own config instead. https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_Origin.html",
	},
	{
		Operation: "aws.elasticloadbalancingv2.DescribeListeners",
		Field:     "/DescribeListenersResponse/DescribeListenersResult/Listeners/member/Port",
		Reason:    "A Gateway Load Balancer listener has no port, so AWS leaves Port out of it. https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_CreateListener.html",
	},
	{
		Operation: "aws.elasticloadbalancingv2.DescribeListeners",
		Field:     "/DescribeListenersResponse/DescribeListenersResult/Listeners/member/Protocol",
		Reason:    "A Gateway Load Balancer listener has no protocol, so AWS leaves Protocol out of it, and such a listener is not HTTPS. https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_CreateListener.html",
	},
	{
		Operation: "aws.elasticloadbalancingv2.DescribeListeners",
		Field:     "/DescribeListenersResponse/DescribeListenersResult/Listeners/member/SslPolicy",
		Reason:    "Only HTTPS and TLS listeners have a security policy, so AWS leaves SslPolicy out of every other listener. https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_CreateListener.html",
	},
	{
		Operation: "aws.elasticloadbalancingv2.DescribeListeners",
		Field:     "/DescribeListenersResponse/DescribeListenersResult/Listeners/member/DefaultActions/member/RedirectConfig/Protocol",
		Reason:    "A redirect that sets no protocol keeps the request's own protocol (#{protocol}), so it does not send the client to HTTPS. https://docs.aws.amazon.com/elasticloadbalancing/latest/application/rule-action-types.html",
	},
	{
		Operation: "aws.elasticloadbalancingv2.DescribeTargetGroups",
		Field:     "/DescribeTargetGroupsResponse/DescribeTargetGroupsResult/TargetGroups/member/LoadBalancerArns",
		Reason:    "LoadBalancerArns lists the load balancers that route to a target group, and it is optional, so a target group without it has none and is not attached. https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_TargetGroup.html",
	},
	{
		Operation: "aws.lambda.ListAliases",
		Field:     "/Aliases",
		Reason:    "AWS's JSON protocols leave an empty list out, so an answer without Aliases means the function has no aliases. https://docs.aws.amazon.com/lambda/latest/api/API_ListAliases.html",
	},
	{
		Operation: "aws.lambda.ListFunctionUrlConfigs",
		Field:     "/FunctionUrlConfigs",
		Reason:    "Lambda sends an empty FunctionUrlConfigs list for a function with no function URL, and AWS's JSON protocols may leave an empty list out, so an answer without the list means the function has no URL. https://docs.aws.amazon.com/lambda/latest/api/API_ListFunctionUrlConfigs.html",
	},
	{
		Operation: "aws.lambda.ListFunctions",
		Field:     "/Functions",
		Reason:    "AWS's JSON protocols leave an empty list out, so an answer without Functions means the region has no functions. https://docs.aws.amazon.com/lambda/latest/api/API_ListFunctions.html",
	},
	{
		Operation: "aws.lambda.ListFunctions",
		Field:     "/Functions/*/Runtime",
		Reason:    "A function deployed as a container image has no managed runtime, so Lambda leaves Runtime out of it. https://docs.aws.amazon.com/lambda/latest/api/API_FunctionConfiguration.html",
	},
	{
		Operation: "aws.lambda.ListFunctions",
		Field:     "/Functions/*/VpcConfig",
		Reason:    "Lambda sends VpcConfig as null or leaves it out for a function that is not connected to a VPC. https://docs.aws.amazon.com/lambda/latest/api/API_FunctionConfiguration.html",
	},
	{
		Operation: "aws.wafv2.GetRuleGroup",
		Field:     "/RuleGroup/Rules/*/Action/Block",
		Reason:    "A rule action holds only the action the rule takes, so Block is absent from a rule that allows, counts, or challenges. https://docs.aws.amazon.com/waf/latest/APIReference/API_RuleAction.html",
	},
	{
		Operation: "aws.wafv2.GetRuleGroup",
		Field:     "/RuleGroup/Rules/*/Statement/RateBasedStatement",
		Reason:    "A statement holds only the one statement type the rule uses, so RateBasedStatement is absent from a rule that is not rate based. https://docs.aws.amazon.com/waf/latest/APIReference/API_Statement.html",
	},
	{
		Operation: "aws.wafv2.GetWebACL",
		Field:     "/WebACL/Rules",
		Reason:    "Rules is optional on a web ACL, and AWS's JSON protocols leave an empty list out, so a web ACL without Rules has no rules. https://docs.aws.amazon.com/waf/latest/APIReference/API_WebACL.html",
	},
	{
		Operation: "aws.wafv2.GetWebACL",
		Field:     "/WebACL/Rules/*/OverrideAction/None",
		Reason:    "An override action holds either Count or None, so None is absent from a rule group reference that is overridden to count. https://docs.aws.amazon.com/waf/latest/APIReference/API_OverrideAction.html",
	},
	{
		Operation: "aws.wafv2.GetWebACL",
		Field:     "/WebACL/Rules/*/Statement/RateBasedStatement",
		Reason:    "A statement holds only the one statement type the rule uses, so RateBasedStatement is absent from a rule that is not rate based. https://docs.aws.amazon.com/waf/latest/APIReference/API_Statement.html",
	},
	{
		Operation: "aws.wafv2.GetWebACL",
		Field:     "/WebACL/Rules/*/Statement/RuleGroupReferenceStatement",
		Reason:    "A statement holds only the one statement type the rule uses, so RuleGroupReferenceStatement is absent from a rule that does not run a rule group. https://docs.aws.amazon.com/waf/latest/APIReference/API_Statement.html",
	},
	{
		Operation: "aws.wafv2.ListResourcesForWebACL",
		Field:     "/ResourceArns",
		Reason:    "AWS's JSON protocols leave an empty list out, so an answer without ResourceArns means the web ACL protects no load balancers. https://docs.aws.amazon.com/waf/latest/APIReference/API_ListResourcesForWebACL.html",
	},
	{
		Operation: "aws.wafv2.ListWebACLs",
		Field:     "/WebACLs",
		Reason:    "AWS's JSON protocols leave an empty list out, so an answer without WebACLs means the scope has no web ACLs. https://docs.aws.amazon.com/waf/latest/APIReference/API_ListWebACLs.html",
	},
}

var kitPopulationsNetwork = []collectortest.Population{
	{
		Operation: "aws.elasticloadbalancingv2.DescribeListeners",
		List:      "/DescribeListenersResponse/DescribeListenersResult/Listeners",
		Reason:    "An empty Listeners list means the load balancer has no listeners, so it serves nothing over HTTPS.",
	},
	{
		Operation: "aws.elasticloadbalancingv2.DescribeLoadBalancers",
		List:      "/DescribeLoadBalancersResponse/DescribeLoadBalancersResult/LoadBalancers",
		Reason:    "An empty LoadBalancers list means the region has no load balancers.",
	},
	{
		Operation: "aws.elasticloadbalancingv2.DescribeTargetGroups",
		List:      "/DescribeTargetGroupsResponse/DescribeTargetGroupsResult/TargetGroups",
		Reason:    "An empty TargetGroups list means the region has no target groups.",
	},
	{
		Operation: "aws.elasticloadbalancingv2.DescribeTargetGroups",
		List:      "/DescribeTargetGroupsResponse/DescribeTargetGroupsResult/TargetGroups/member/LoadBalancerArns",
		Reason:    "An empty LoadBalancerArns list means no load balancer routes to the target group, so it is not attached.",
	},
	{
		Operation: "aws.lambda.ListAliases",
		List:      "/Aliases",
		Reason:    "An empty Aliases list means the function has no aliases, so there is no alias policy to read.",
	},
	{
		Operation: "aws.lambda.ListFunctionUrlConfigs",
		List:      "/FunctionUrlConfigs",
		Reason:    "An empty FunctionUrlConfigs list means the function has no function URL.",
	},
	{
		Operation: "aws.lambda.ListFunctions",
		List:      "/Functions",
		Reason:    "An empty Functions list means the region has no Lambda functions.",
	},
	{
		Operation: "aws.wafv2.GetLoggingConfiguration",
		List:      "/LoggingConfiguration/LogDestinationConfigs",
		Reason:    "A logging configuration with no destinations sends the web ACL's logs nowhere, so logging is off.",
	},
	{
		Operation: "aws.wafv2.GetRuleGroup",
		List:      "/RuleGroup/Rules",
		Reason:    "An empty Rules list means the rule group has no rules, so none of them blocks by rate.",
	},
	{
		Operation: "aws.wafv2.GetWebACL",
		List:      "/WebACL/Rules",
		Reason:    "An empty Rules list means the web ACL has no rules, so it enforces no rate limit.",
	},
	{
		Operation: "aws.wafv2.ListResourcesForWebACL",
		List:      "/ResourceArns",
		Reason:    "An empty ResourceArns list means the web ACL protects no load balancers.",
	},
	{
		Operation: "aws.wafv2.ListWebACLs",
		List:      "/WebACLs",
		Reason:    "An empty WebACLs list means the scope has no web ACLs.",
	},
}

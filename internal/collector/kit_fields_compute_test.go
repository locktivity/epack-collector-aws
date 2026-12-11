package collector

import "github.com/locktivity/epack/componentsdk/collectortest"

const (
	asgGroups       = "/DescribeAutoScalingGroupsResponse/DescribeAutoScalingGroupsResult/AutoScalingGroups"
	ec2Instances    = "/DescribeInstancesResponse/reservationSet/item/instancesSet"
	ec2Ingress      = "/DescribeSecurityGroupsResponse/securityGroupInfo/item/ipPermissions"
	ipPermissionURL = "https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_IpPermission.html"
)

var kitOmissionsCompute = []collectortest.Omission{
	{
		Operation: "aws.autoscaling.DescribeAutoScalingGroups",
		Field:     asgGroups + "/member/HealthCheckGracePeriod",
		Reason:    "Auto Scaling may leave HealthCheckGracePeriod out of a group, which then has the default grace period of 0 seconds. The collector leaves the grace period out rather than report a value. https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_CreateAutoScalingGroup.html",
	},
	{
		Operation: "aws.autoscaling.DescribeAutoScalingGroups",
		Field:     asgGroups + "/member/LaunchTemplate",
		Reason:    "Auto Scaling leaves LaunchTemplate out of a group that launches from a launch configuration or from a mixed instances policy. https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_AutoScalingGroup.html",
	},
	{
		Operation: "aws.autoscaling.DescribeAutoScalingGroups",
		Field:     asgGroups + "/member/TargetGroupARNs",
		Reason:    "TargetGroupARNs is optional in an Auto Scaling group, and a group with no Elastic Load Balancing target groups attached has none to list. The collector reads its absence as no target groups. https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_AutoScalingGroup.html",
	},
	{
		Operation: "aws.ec2.DescribeSecurityGroups",
		Field:     ec2Ingress + "/item/fromPort",
		Reason:    "EC2 leaves fromPort out of a rule for all protocols (-1) or a protocol number other than tcp, udp, icmp or icmpv6, since such a rule allows every port. The collector treats a -1 rule as covering every port. " + ipPermissionURL,
	},
	{
		Operation: "aws.ec2.DescribeSecurityGroups",
		Field:     ec2Ingress + "/item/toPort",
		Reason:    "EC2 leaves toPort out of a rule for all protocols (-1) or a protocol number other than tcp, udp, icmp or icmpv6, since such a rule allows every port. The collector treats a -1 rule as covering every port. " + ipPermissionURL,
	},
	{
		Operation: "aws.ec2.DescribeSecurityGroups",
		Field:     ec2Ingress + "/item/ipRanges",
		Reason:    "EC2 may leave ipRanges out of a rule that has no IPv4 ranges, such as a rule whose sources are other security groups, IPv6 ranges or prefix lists. The collector reads its absence as no IPv4 sources. " + ipPermissionURL,
	},
	{
		Operation: "aws.ecs.DescribeServices",
		Field:     "/services/*/deploymentConfiguration/deploymentCircuitBreaker",
		Reason:    "Only a service on the rolling update (ECS) deployment type can use the deployment circuit breaker, and ECS leaves deploymentCircuitBreaker out of a service that has none. The collector reads its absence as the circuit breaker being off. https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_DeploymentCircuitBreaker.html",
	},
	{
		Operation: "aws.ecs.DescribeServices",
		Field:     "/services/*/healthCheckGracePeriodSeconds",
		Reason:    "ECS leaves healthCheckGracePeriodSeconds out of a service created without one, which then uses 0. The collector leaves the grace period out rather than report a value. https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_CreateService.html",
	},
}

var kitPopulationsCompute = []collectortest.Population{
	{
		Operation: "aws.applicationautoscaling.DescribeScalableTargets",
		List:      "/ScalableTargets",
		Reason:    "An empty list means no ECS service is registered with Application Auto Scaling.",
	},
	{
		Operation: "aws.applicationautoscaling.DescribeScalingPolicies",
		List:      "/ScalingPolicies",
		Reason:    "An empty list means no ECS service has a scaling policy.",
	},
	{
		Operation: "aws.autoscaling.DescribeAutoScalingGroups",
		List:      asgGroups,
		Reason:    "An empty list means the region has no Auto Scaling groups.",
	},
	{
		Operation: "aws.autoscaling.DescribeAutoScalingGroups",
		List:      asgGroups + "/member/AvailabilityZones",
		Reason:    "An empty list means the group names no Availability Zones.",
	},
	{
		Operation: "aws.autoscaling.DescribeAutoScalingGroups",
		List:      asgGroups + "/member/TargetGroupARNs",
		Reason:    "An empty list means no target group is attached to the group.",
	},
	{
		Operation: "aws.autoscaling.DescribePolicies",
		List:      "/DescribePoliciesResponse/DescribePoliciesResult/ScalingPolicies",
		Reason:    "An empty list means no Auto Scaling group in the region has a scaling policy.",
	},
	{
		Operation: "aws.ec2.DescribeFlowLogs",
		List:      "/DescribeFlowLogsResponse/flowLogSet",
		Reason:    "An empty list means the region has no flow logs, so no VPC publishes one.",
	},
	{
		Operation: "aws.ec2.DescribeImages",
		List:      "/DescribeImagesResponse/imagesSet",
		Reason:    "An empty list means the account owns no AMIs in the region.",
	},
	{
		Operation: "aws.ec2.DescribeInstances",
		List:      "/DescribeInstancesResponse/reservationSet",
		Reason:    "An empty list means the region has no instances.",
	},
	{
		Operation: "aws.ec2.DescribeInstances",
		List:      ec2Instances,
		Reason:    "An empty list means the reservation holds no instances.",
	},
	{
		Operation: "aws.ec2.DescribeInstances",
		List:      ec2Instances + "/item/blockDeviceMapping",
		Reason:    "An empty list means the instance has no EBS volumes attached, so it has no root EBS volume to judge.",
	},
	{
		Operation: "aws.ec2.DescribeSecurityGroups",
		List:      "/DescribeSecurityGroupsResponse/securityGroupInfo",
		Reason:    "An empty list means the region has no security groups.",
	},
	{
		Operation: "aws.ec2.DescribeSecurityGroups",
		List:      ec2Ingress,
		Reason:    "An empty list means the security group has no inbound rules.",
	},
	{
		Operation: "aws.ec2.DescribeSecurityGroups",
		List:      ec2Ingress + "/item/ipRanges",
		Reason:    "An empty list means the rule admits no IPv4 range; its sources are IPv6 ranges, prefix lists or other groups.",
	},
	{
		Operation: "aws.ec2.DescribeSnapshots",
		List:      "/DescribeSnapshotsResponse/snapshotSet",
		Reason:    "An empty list means the account owns no snapshots in the region.",
	},
	{
		Operation: "aws.ec2.DescribeVolumes",
		List:      "/DescribeVolumesResponse/volumeSet",
		Reason:    "An empty list means the region has no EBS volumes.",
	},
	{
		Operation: "aws.ec2.DescribeVolumes",
		List:      "/DescribeVolumesResponse/volumeSet/item/attachmentSet",
		Reason:    "An empty list means the volume is not attached to an instance.",
	},
	{
		Operation: "aws.ec2.DescribeVpcs",
		List:      "/DescribeVpcsResponse/vpcSet",
		Reason:    "An empty list means the region has no VPCs.",
	},
	{
		Operation: "aws.ecs.DescribeServices",
		List:      "/services/*/loadBalancers",
		Reason:    "An empty list means the service has no load balancer.",
	},
	{
		Operation: "aws.ecs.DescribeServices",
		List:      "/services/*/networkConfiguration/awsvpcConfiguration/subnets",
		Reason:    "An empty list means the service's network configuration names no subnets.",
	},
	{
		Operation: "aws.ecs.ListClusters",
		List:      "/clusterArns",
		Reason:    "An empty list means the region has no ECS clusters.",
	},
	{
		Operation: "aws.ecs.ListServices",
		List:      "/serviceArns",
		Reason:    "An empty list means the cluster has no services.",
	},
}

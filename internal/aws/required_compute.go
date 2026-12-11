package aws

// requiredCompute lists the fields the EC2, Auto Scaling, Application Auto
// Scaling and ECS calls must hold, as requiredFields describes them.
var requiredCompute = map[string][]string{
	"aws.applicationautoscaling.DescribeScalableTargets": {
		"/ScalableTargets",
		"/ScalableTargets/*/MaxCapacity",
		"/ScalableTargets/*/MinCapacity",
		"/ScalableTargets/*/ResourceId",
	},
	"aws.applicationautoscaling.DescribeScalingPolicies": {
		"/ScalingPolicies",
		"/ScalingPolicies/*/ResourceId",
	},
	"aws.autoscaling.DescribeAutoScalingGroups": {
		"/DescribeAutoScalingGroupsResponse/DescribeAutoScalingGroupsResult/AutoScalingGroups",
		"/DescribeAutoScalingGroupsResponse/DescribeAutoScalingGroupsResult/AutoScalingGroups/member/AutoScalingGroupName",
		"/DescribeAutoScalingGroupsResponse/DescribeAutoScalingGroupsResult/AutoScalingGroups/member/AvailabilityZones",
		"/DescribeAutoScalingGroupsResponse/DescribeAutoScalingGroupsResult/AutoScalingGroups/member/DesiredCapacity",
		"/DescribeAutoScalingGroupsResponse/DescribeAutoScalingGroupsResult/AutoScalingGroups/member/HealthCheckType",
		"/DescribeAutoScalingGroupsResponse/DescribeAutoScalingGroupsResult/AutoScalingGroups/member/MaxSize",
		"/DescribeAutoScalingGroupsResponse/DescribeAutoScalingGroupsResult/AutoScalingGroups/member/MinSize",
	},
	"aws.autoscaling.DescribePolicies": {
		"/DescribePoliciesResponse/DescribePoliciesResult/ScalingPolicies",
		"/DescribePoliciesResponse/DescribePoliciesResult/ScalingPolicies/member/AutoScalingGroupName",
	},
	"aws.ec2.DescribeFlowLogs": {
		"/DescribeFlowLogsResponse/flowLogSet",
		"/DescribeFlowLogsResponse/flowLogSet/item/resourceId",
	},
	"aws.ec2.DescribeImages": {
		"/DescribeImagesResponse/imagesSet",
	},
	"aws.ec2.DescribeInstances": {
		"/DescribeInstancesResponse/reservationSet/item/instancesSet",
		"/DescribeInstancesResponse/reservationSet/item/instancesSet/item/rootDeviceName",
		"/DescribeInstancesResponse/reservationSet/item/instancesSet/item/instanceState",
		"/DescribeInstancesResponse/reservationSet/item/instancesSet/item/instanceState/name",
		"/DescribeInstancesResponse/reservationSet/item/instancesSet/item/metadataOptions",
		"/DescribeInstancesResponse/reservationSet/item/instancesSet/item/metadataOptions/httpPutResponseHopLimit",
		"/DescribeInstancesResponse/reservationSet/item/instancesSet/item/metadataOptions/httpTokens",
		"/DescribeInstancesResponse/reservationSet/item/instancesSet/item/blockDeviceMapping",
		"/DescribeInstancesResponse/reservationSet/item/instancesSet/item/blockDeviceMapping/item/deviceName",
		"/DescribeInstancesResponse/reservationSet/item/instancesSet/item/blockDeviceMapping/item/ebs",
		"/DescribeInstancesResponse/reservationSet/item/instancesSet/item/blockDeviceMapping/item/ebs/volumeId",
	},
	"aws.ec2.DescribeSecurityGroups": {
		"/DescribeSecurityGroupsResponse/securityGroupInfo",
		"/DescribeSecurityGroupsResponse/securityGroupInfo/item/groupName",
		"/DescribeSecurityGroupsResponse/securityGroupInfo/item/ipPermissions",
		"/DescribeSecurityGroupsResponse/securityGroupInfo/item/ipPermissions/item/ipProtocol",
		"/DescribeSecurityGroupsResponse/securityGroupInfo/item/ipPermissions/item/ipRanges/item/cidrIp",
	},
	"aws.ec2.DescribeSnapshots": {
		"/DescribeSnapshotsResponse/snapshotSet",
	},
	"aws.ec2.DescribeVolumes": {
		"/DescribeVolumesResponse/volumeSet",
		"/DescribeVolumesResponse/volumeSet/item/attachmentSet",
		"/DescribeVolumesResponse/volumeSet/item/encrypted",
		"/DescribeVolumesResponse/volumeSet/item/volumeId",
	},
	"aws.ec2.DescribeVpcs": {
		"/DescribeVpcsResponse/vpcSet",
		"/DescribeVpcsResponse/vpcSet/item/vpcId",
	},
	"aws.ecs.DescribeServices": {
		"/services/*/desiredCount",
		"/services/*/loadBalancers",
		"/services/*/runningCount",
		"/services/*/serviceName",
		"/services/*/deploymentConfiguration",
		"/services/*/deploymentConfiguration/maximumPercent",
		"/services/*/deploymentConfiguration/minimumHealthyPercent",
		"/services/*/deploymentConfiguration/deploymentCircuitBreaker/enable",
		"/services/*/deploymentConfiguration/deploymentCircuitBreaker/rollback",
		"/services/*/networkConfiguration/awsvpcConfiguration/subnets",
	},
	"aws.ecs.ListClusters": {
		"/clusterArns",
	},
	"aws.ecs.ListServices": {
		"/serviceArns",
	},
}

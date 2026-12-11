package collector

import "github.com/locktivity/epack/componentsdk/collectortest"

const (
	rdsInstancesPath = "/DescribeDBInstancesResponse/DescribeDBInstancesResult/DBInstances"
	rdsClustersPath  = "/DescribeDBClustersResponse/DescribeDBClustersResult/DBClusters"
	rdsParamsPath    = "/DescribeDBParametersResponse/DescribeDBParametersResult/Parameters"
	rdsSubsPath      = "/DescribeEventSubscriptionsResponse/DescribeEventSubscriptionsResult/EventSubscriptionsList"
)

var kitOmissionsStorage = []collectortest.Omission{
	{
		Operation: "aws.cloudtrail.DescribeTrails", Field: "/trailList/*/CloudWatchLogsLogGroupArn",
		Reason: "CloudTrail returns a trail's string settings only when the trail has them, so CloudWatchLogsLogGroupArn is left out of a trail that does not deliver to CloudWatch Logs. https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_DescribeTrails.html",
	},
	{
		Operation: "aws.cloudtrail.DescribeTrails", Field: "/trailList/*/KmsKeyId",
		Reason: "CloudTrail returns KmsKeyId only for a trail whose log files are encrypted with a KMS customer managed key. https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_DescribeTrails.html",
	},
	{
		Operation: "aws.cloudwatchlogs.DescribeLogGroups", Field: "/logGroups/*/kmsKeyId",
		Reason: "AWS leaves kmsKeyId out of a log group that is not encrypted with a KMS key. https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_LogGroup.html",
	},
	{
		Operation: "aws.cloudwatchlogs.DescribeLogGroups", Field: "/logGroups/*/retentionInDays",
		Reason: "AWS leaves retentionInDays out of a log group with no retention policy, and log events in such a group do not expire. https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DeleteRetentionPolicy.html",
	},
	{
		Operation: "aws.rds.DescribeDBClusters", Field: rdsClustersPath + "/DBCluster",
		Reason: "RDS answers an empty DBClusters element when the Region has no DB clusters, so an answer without a DBCluster element lists none. https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeDBClusters.html",
	},
	{
		Operation: "aws.rds.DescribeDBInstances", Field: rdsInstancesPath + "/DBInstance",
		Reason: "RDS answers an empty DBInstances element when the Region has no DB instances, so an answer without a DBInstance element lists none. https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeDBInstances.html",
	},
	{
		Operation: "aws.rds.DescribeDBInstances", Field: rdsInstancesPath + "/DBInstance/EnabledCloudwatchLogsExports",
		Reason: "EnabledCloudwatchLogsExports lists the log types an instance exports to CloudWatch Logs, and RDS leaves it out of an instance that exports none. https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DBInstance.html",
	},
	{
		Operation: "aws.rds.DescribeDBInstances", Field: rdsInstancesPath + "/DBInstance/Endpoint",
		Reason: "RDS might not show the endpoint of an instance that is still being created, and the collector then has no port to check. https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DBInstance.html",
	},
	{
		Operation: "aws.rds.DescribeDBInstances", Field: rdsInstancesPath + "/DBInstance/VpcSecurityGroups/VpcSecurityGroupMembership",
		Reason: "An instance in an Aurora PostgreSQL cluster without VPC networking belongs to no VPC security group, so RDS lists none, and the collector then has no ingress rules to check. https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DBInstance.html",
	},
	{
		Operation: "aws.rds.DescribeDBParameters", Field: rdsParamsPath + "/Parameter/ParameterValue",
		Reason: "RDS leaves ParameterValue out of a parameter that has no value set in the group, as the engine-default parameters in the documented example show. https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeDBParameters.html",
	},
	{
		Operation: "aws.rds.DescribeEventSubscriptions", Field: rdsSubsPath + "/EventSubscription",
		Reason: "RDS answers an empty EventSubscriptionsList element when the Region has no event subscriptions, so an answer without an EventSubscription element lists none. https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeEventSubscriptions.html",
	},
	{
		Operation: "aws.s3.GetBucketLogging", Field: "/BucketLoggingStatus/LoggingEnabled",
		Reason: "S3 answers a BucketLoggingStatus without LoggingEnabled for a bucket whose server access logging is off. https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketLogging.html",
	},
	{
		Operation: "aws.s3.GetBucketPolicy", Field: "/Statement/*/Action",
		Reason: "A policy statement names its actions in Action or, by exclusion, in NotAction, so a statement without Action does not cover every S3 action. https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notaction.html",
	},
	{
		Operation: "aws.s3.GetBucketPolicy", Field: "/Statement/*/Principal",
		Reason: "A bucket policy statement names its principals in Principal or, by exclusion, in NotPrincipal, so a statement without Principal does not cover every principal. https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notprincipal.html",
	},
	{
		Operation: "aws.s3.GetBucketPolicy", Field: "/Statement/*/Resource",
		Reason: "A policy statement names its resources in Resource or, by exclusion, in NotResource, so a statement without Resource does not cover the whole bucket. https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notresource.html",
	},
	{
		Operation: "aws.s3.GetBucketPolicy", Field: "/Statement/*/Condition/Bool/aws:SecureTransport",
		Reason: "A statement without an aws:SecureTransport condition does not test whether the request used TLS, so it does not deny plaintext requests. https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-securetransport",
	},
	{
		Operation: "aws.s3.GetObjectLockConfiguration", Field: "/ObjectLockConfiguration/Rule/DefaultRetention",
		Reason: "DefaultRetention is optional, and S3 leaves it out of a bucket with Object Lock on but no default retention period, which does not lock new objects by default. https://docs.aws.amazon.com/AmazonS3/latest/API/API_DefaultRetention.html",
	},
	{
		Operation: "aws.s3.GetBucketVersioning", Field: "/VersioningConfiguration/Status",
		Reason: "S3 returns no Status for a bucket on which versioning was never enabled or suspended. https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketVersioning.html",
	},
}

var kitPopulationsStorage = []collectortest.Population{
	{
		Operation: "aws.cloudtrail.DescribeTrails", List: "/trailList",
		Reason: "DescribeTrails lists every trail in the Region, shadow trails included, so an empty list means the Region has no trails.",
	},
	{
		Operation: "aws.cloudwatchlogs.DescribeLogGroups", List: "/logGroups",
		Reason: "DescribeLogGroups lists every log group in the Region, so an empty list means there are none.",
	},
	{
		Operation: "aws.configservice.DescribeConfigurationRecorders", List: "/ConfigurationRecorders",
		Reason: "DescribeConfigurationRecorders lists every recorder in the Region, so an empty list means AWS Config has no recorder there.",
	},
	{
		Operation: "aws.configservice.DescribeConfigurationRecorderStatus", List: "/ConfigurationRecordersStatus",
		Reason: "DescribeConfigurationRecorderStatus lists a status for every recorder in the Region, so an empty list means no recorder is recording.",
	},
	{
		Operation: "aws.rds.DescribeDBInstances", List: rdsInstancesPath + "/DBInstance/EnabledCloudwatchLogsExports",
		Reason: "An empty EnabledCloudwatchLogsExports means the instance exports no log types to CloudWatch Logs.",
	},
	{
		Operation: "aws.rds.DescribeDBParameters", List: rdsParamsPath,
		Reason: "DescribeDBParameters lists every parameter of the group, so an empty list means the group sets none of the logging parameters.",
	},
	{
		Operation: "aws.s3.GetBucketPolicy", List: "/Statement",
		Reason: "A policy with no statements denies nothing, so no statement in it enforces TLS.",
	},
	{
		Operation: "aws.s3.GetBucketPolicy", List: "/Statement/*/Resource",
		Reason: "A statement with an empty Resource list applies to no resource, so it does not cover the bucket.",
	},
	{
		Operation: "aws.s3.ListBuckets", List: "/ListAllMyBucketsResult/Buckets",
		Reason: "ListBuckets lists every bucket the account owns, so an empty Buckets element means the account has no buckets.",
	},
}

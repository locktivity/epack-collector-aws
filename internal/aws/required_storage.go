package aws

// requiredStorage lists the fields the RDS, S3, CloudTrail, CloudWatch Logs
// and AWS Config calls must hold, as requiredFields describes them.
var requiredStorage = map[string][]string{
	"aws.cloudtrail.DescribeTrails": {
		"/trailList",
		"/trailList/*/IsMultiRegionTrail",
		"/trailList/*/IsOrganizationTrail",
		"/trailList/*/LogFileValidationEnabled",
		"/trailList/*/S3BucketName",
	},
	"aws.cloudwatchlogs.DescribeLogGroups": {
		"/logGroups",
		"/logGroups/*/storedBytes",
	},
	"aws.configservice.DescribeConfigurationRecorderStatus": {
		"/ConfigurationRecordersStatus",
		"/ConfigurationRecordersStatus/*/name",
		"/ConfigurationRecordersStatus/*/recording",
	},
	"aws.configservice.DescribeConfigurationRecorders": {
		"/ConfigurationRecorders",
		"/ConfigurationRecorders/*/name",
		"/ConfigurationRecorders/*/recordingGroup",
		"/ConfigurationRecorders/*/recordingGroup/allSupported",
		"/ConfigurationRecorders/*/recordingGroup/includeGlobalResourceTypes",
	},
	"aws.rds.DescribeDBClusters": {
		"/DescribeDBClustersResponse/DescribeDBClustersResult/DBClusters/DBCluster/BackupRetentionPeriod",
		"/DescribeDBClustersResponse/DescribeDBClustersResult/DBClusters/DBCluster/MultiAZ",
		"/DescribeDBClustersResponse/DescribeDBClustersResult/DBClusters/DBCluster/StorageEncrypted",
	},
	"aws.rds.DescribeDBInstances": {
		"/DescribeDBInstancesResponse/DescribeDBInstancesResult/DBInstances/DBInstance/BackupRetentionPeriod",
		"/DescribeDBInstancesResponse/DescribeDBInstancesResult/DBInstances/DBInstance/DeletionProtection",
		"/DescribeDBInstancesResponse/DescribeDBInstancesResult/DBInstances/DBInstance/Engine",
		"/DescribeDBInstancesResponse/DescribeDBInstancesResult/DBInstances/DBInstance/MultiAZ",
		"/DescribeDBInstancesResponse/DescribeDBInstancesResult/DBInstances/DBInstance/StorageEncrypted",
		"/DescribeDBInstancesResponse/DescribeDBInstancesResult/DBInstances/DBInstance/Endpoint/Port",
		"/DescribeDBInstancesResponse/DescribeDBInstancesResult/DBInstances/DBInstance/DBParameterGroups",
		"/DescribeDBInstancesResponse/DescribeDBInstancesResult/DBInstances/DBInstance/DBParameterGroups/DBParameterGroup",
		"/DescribeDBInstancesResponse/DescribeDBInstancesResult/DBInstances/DBInstance/DBParameterGroups/DBParameterGroup/DBParameterGroupName",
		"/DescribeDBInstancesResponse/DescribeDBInstancesResult/DBInstances/DBInstance/VpcSecurityGroups/VpcSecurityGroupMembership/VpcSecurityGroupId",
	},
	"aws.rds.DescribeDBParameters": {
		"/DescribeDBParametersResponse/DescribeDBParametersResult/Parameters/Parameter/ParameterName",
	},
	"aws.rds.DescribeEventSubscriptions": {
		"/DescribeEventSubscriptionsResponse/DescribeEventSubscriptionsResult/EventSubscriptionsList/EventSubscription/Enabled",
	},
	"aws.s3.GetBucketLogging": {
		"/BucketLoggingStatus/LoggingEnabled/TargetBucket",
	},
	"aws.s3.GetBucketPolicy": {
		"/Statement/*/Effect",
	},
	"aws.s3.GetObjectLockConfiguration": {
		"/ObjectLockConfiguration/Rule/DefaultRetention/Mode",
	},
	"aws.s3.GetPublicAccessBlock": {
		"/PublicAccessBlockConfiguration/BlockPublicPolicy",
		"/PublicAccessBlockConfiguration/RestrictPublicBuckets",
	},
	"aws.s3.ListBuckets": {
		"/ListAllMyBucketsResult/Buckets",
	},
}

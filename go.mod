module github.com/locktivity/epack-collector-aws

go 1.27.0

toolchain go1.27.5

require (
	github.com/aws/aws-sdk-go-v2 v1.49.0
	github.com/aws/aws-sdk-go-v2/config v1.33.27
	github.com/aws/aws-sdk-go-v2/credentials v1.21.8
	github.com/aws/aws-sdk-go-v2/service/accessanalyzer v1.57.15
	github.com/aws/aws-sdk-go-v2/service/applicationautoscaling v1.51.15
	github.com/aws/aws-sdk-go-v2/service/autoscaling v1.82.3
	github.com/aws/aws-sdk-go-v2/service/cloudfront v1.78.3
	github.com/aws/aws-sdk-go-v2/service/cloudtrail v1.65.15
	github.com/aws/aws-sdk-go-v2/service/cloudwatch v1.77.1
	github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs v1.92.5
	github.com/aws/aws-sdk-go-v2/service/configservice v1.76.3
	github.com/aws/aws-sdk-go-v2/service/ec2 v1.352.0
	github.com/aws/aws-sdk-go-v2/service/ecs v1.106.3
	github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2 v1.65.3
	github.com/aws/aws-sdk-go-v2/service/eventbridge v1.55.14
	github.com/aws/aws-sdk-go-v2/service/guardduty v1.102.3
	github.com/aws/aws-sdk-go-v2/service/iam v1.70.0
	github.com/aws/aws-sdk-go-v2/service/identitystore v1.50.4
	github.com/aws/aws-sdk-go-v2/service/inspector2 v1.65.3
	github.com/aws/aws-sdk-go-v2/service/kms v1.63.3
	github.com/aws/aws-sdk-go-v2/service/lambda v1.118.3
	github.com/aws/aws-sdk-go-v2/service/organizations v1.64.0
	github.com/aws/aws-sdk-go-v2/service/rds v1.136.0
	github.com/aws/aws-sdk-go-v2/service/s3 v1.117.1
	github.com/aws/aws-sdk-go-v2/service/s3control v1.82.1
	github.com/aws/aws-sdk-go-v2/service/secretsmanager v1.51.3
	github.com/aws/aws-sdk-go-v2/service/securityhub v1.88.3
	github.com/aws/aws-sdk-go-v2/service/sesv2 v1.80.3
	github.com/aws/aws-sdk-go-v2/service/sns v1.48.3
	github.com/aws/aws-sdk-go-v2/service/ssm v1.84.3
	github.com/aws/aws-sdk-go-v2/service/ssoadmin v1.53.3
	github.com/aws/aws-sdk-go-v2/service/sts v1.55.0
	github.com/aws/aws-sdk-go-v2/service/wafv2 v1.89.0
	github.com/aws/smithy-go v1.28.11
	github.com/locktivity/epack v0.14.3
)

require (
	github.com/aws/aws-sdk-go-v2/aws/protocol/eventstream v1.7.29 // indirect
	github.com/aws/aws-sdk-go-v2/feature/ec2/imds v1.20.12 // indirect
	github.com/aws/aws-sdk-go-v2/internal/configsources v1.5.15 // indirect
	github.com/aws/aws-sdk-go-v2/internal/endpoints/v2 v2.8.15 // indirect
	github.com/aws/aws-sdk-go-v2/internal/v4a v1.5.15 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/accept-encoding v1.13.27 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/checksum v1.11.16 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/presigned-url v1.14.15 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/s3shared v1.20.15 // indirect
	github.com/aws/aws-sdk-go-v2/service/signin v1.14.3 // indirect
	github.com/aws/aws-sdk-go-v2/service/sso v1.39.8 // indirect
	github.com/aws/aws-sdk-go-v2/service/ssooidc v1.44.8 // indirect
	github.com/santhosh-tekuri/jsonschema/v6 v6.0.2 // indirect
	golang.org/x/net v0.64.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
)

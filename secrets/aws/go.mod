module github.com/ArmornetIO/axa/secrets/aws

go 1.27.5

require (
	github.com/ArmornetIO/axa/secrets v0.0.4
	github.com/aws/aws-sdk-go-v2 v1.49.0
	github.com/aws/aws-sdk-go-v2/credentials v1.21.7
	github.com/aws/aws-sdk-go-v2/service/secretsmanager v1.51.3
	github.com/aws/aws-sdk-go-v2/service/sts v1.54.0
	github.com/aws/smithy-go v1.28.13
)

require (
	github.com/aws/aws-sdk-go-v2/feature/ec2/imds v1.20.12 // indirect
	github.com/aws/aws-sdk-go-v2/internal/configsources v1.5.15 // indirect
	github.com/aws/aws-sdk-go-v2/internal/endpoints/v2 v2.8.15 // indirect
	github.com/aws/aws-sdk-go-v2/internal/v4a v1.5.15 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/accept-encoding v1.13.27 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/presigned-url v1.14.15 // indirect
)

replace github.com/ArmornetIO/axa/secrets => ../

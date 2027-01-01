package aws

import (
	"context"
	"errors"

	aws "github.com/falcosecurity/falco-talon/internal/aws/client"
	"github.com/falcosecurity/falco-talon/internal/events"
)

func GetAwsContext(_ *events.Event) (map[string]any, error) {
	imdsClient := aws.GetImdsClient()
	if imdsClient == nil {
		return nil, errors.New("the aws client is not initialized")
	}

	info, err := imdsClient.GetIAMInfo(context.Background(), nil)
	if err != nil {
		return nil, err
	}

	region, err := imdsClient.GetRegion(context.Background(), nil)
	if err != nil {
		return nil, err
	}

	elements := make(map[string]any)
	elements["aws.instance_profile_arn"] = info.InstanceProfileArn
	elements["aws.instance_profile_id"] = info.InstanceProfileID
	elements["aws.region"] = region.Region
	return elements, nil
}

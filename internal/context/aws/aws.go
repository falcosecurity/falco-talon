package aws

import (
	"context"
	"errors"
	"time"

	aws "github.com/falcosecurity/falco-talon/internal/aws/client"
	"github.com/falcosecurity/falco-talon/internal/events"
)

// imdsTimeout bounds the whole IMDS round trip. Events are consumed one at a
// time, so an instance metadata service that never answers would otherwise
// hold up every event behind it, not just the action asking for this context.
const imdsTimeout = 5 * time.Second

func GetAwsContext(ctx context.Context, _ *events.Event) (map[string]any, error) {
	imdsClient := aws.GetImdsClient()
	if imdsClient == nil {
		return nil, errors.New("the aws client is not initialized")
	}

	ctx, cancel := context.WithTimeout(ctx, imdsTimeout)
	defer cancel()

	info, err := imdsClient.GetIAMInfo(ctx, nil)
	if err != nil {
		return nil, err
	}

	region, err := imdsClient.GetRegion(ctx, nil)
	if err != nil {
		return nil, err
	}

	elements := make(map[string]any)
	elements["aws.instance_profile_arn"] = info.InstanceProfileArn
	elements["aws.instance_profile_id"] = info.InstanceProfileID
	elements["aws.region"] = region.Region
	return elements, nil
}

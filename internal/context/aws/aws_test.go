package aws

import (
	"testing"

	"github.com/falcosecurity/falco-talon/internal/events"
)

func TestGetAwsContextWithoutClient(t *testing.T) {
	elements, err := GetAwsContext(&events.Event{})
	if err == nil {
		t.Fatalf("expected an error when the aws client is not initialized, got elements %v", elements)
	}
}

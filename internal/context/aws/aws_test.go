package aws

import (
	"context"
	"testing"

	"github.com/falcosecurity/falco-talon/internal/events"
)

func TestGetAwsContextWithoutClient(t *testing.T) {
	elements, err := GetAwsContext(context.Background(), &events.Event{})
	if err == nil {
		t.Fatalf("expected an error when the aws client is not initialized, got elements %v", elements)
	}
}

func TestGetAwsContextIsBounded(t *testing.T) {
	// The IMDS timeout exists so one unreachable metadata service cannot hold
	// up the single event consumer behind it.
	if imdsTimeout <= 0 {
		t.Fatal("expected the IMDS calls to be bounded by a timeout")
	}
}

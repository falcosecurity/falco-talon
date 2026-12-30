package lambda

import (
	"context"
	"net/http"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/lambda"
	"github.com/aws/aws-sdk-go-v2/service/lambda/types"

	"github.com/falcosecurity/falco-talon/internal/events"
	"github.com/falcosecurity/falco-talon/internal/rules"
	"github.com/falcosecurity/falco-talon/utils"
)

type mockLambdaClient struct {
	lastInput  *lambda.InvokeInput
	payload    []byte
	statusCode int32
}

func (m *mockLambdaClient) Invoke(_ context.Context, params *lambda.InvokeInput, _ ...func(*lambda.Options)) (*lambda.InvokeOutput, error) {
	m.lastInput = params
	return &lambda.InvokeOutput{
		StatusCode: m.statusCode,
		Payload:    m.payload,
	}, nil
}

func TestActionnerRunStatusCodes(t *testing.T) {
	tests := []struct {
		name               string
		invocationType     string
		wantInvocationType types.InvocationType
		wantStatus         string
		statusCode         int32
	}{
		{
			name:               "default invocation type 200 OK is success",
			invocationType:     "",
			wantInvocationType: types.InvocationTypeRequestResponse,
			statusCode:         http.StatusOK,
			wantStatus:         utils.SuccessStr,
		},
		{
			name:               "RequestResponse 200 OK is success",
			invocationType:     "RequestResponse",
			wantInvocationType: types.InvocationTypeRequestResponse,
			statusCode:         http.StatusOK,
			wantStatus:         utils.SuccessStr,
		},
		{
			name:               "Event 202 Accepted is success",
			invocationType:     "Event",
			wantInvocationType: types.InvocationTypeEvent,
			statusCode:         http.StatusAccepted,
			wantStatus:         utils.SuccessStr,
		},
		{
			name:               "DryRun 204 No Content is success",
			invocationType:     "DryRun",
			wantInvocationType: types.InvocationTypeDryRun,
			statusCode:         http.StatusNoContent,
			wantStatus:         utils.SuccessStr,
		},
		{
			name:               "Event 500 Internal Server Error is failure",
			invocationType:     "Event",
			wantInvocationType: types.InvocationTypeEvent,
			statusCode:         http.StatusInternalServerError,
			wantStatus:         utils.FailureStr,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mock := &mockLambdaClient{
				statusCode: tt.statusCode,
				payload:    []byte(`{"ok":true}`),
			}
			origGetLambdaClient := getLambdaClient
			getLambdaClient = func() lambdaInvoker { return mock }
			t.Cleanup(func() { getLambdaClient = origGetLambdaClient })

			params := map[string]any{
				"aws_lambda_name": "sample-function",
			}
			if tt.invocationType != "" {
				params["aws_lambda_invocation_type"] = tt.invocationType
			}

			action := &rules.Action{
				Parameters: params,
			}
			event := &events.Event{
				Rule: "Test Rule",
			}

			logLine, data, err := (Actionner{}).Run(event, action)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if data != nil {
				t.Fatalf("expected nil data, got %v", data)
			}
			if mock.lastInput == nil {
				t.Fatalf("expected Invoke to be called")
			}
			if mock.lastInput.InvocationType != tt.wantInvocationType {
				t.Errorf("InvocationType = %q, want %q", mock.lastInput.InvocationType, tt.wantInvocationType)
			}
			if logLine.Status != tt.wantStatus {
				t.Errorf("Status = %q, want %q (statusCode=%d)", logLine.Status, tt.wantStatus, tt.statusCode)
			}
		})
	}
}

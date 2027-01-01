package lambda

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	"github.com/aws/aws-sdk-go-v2/service/lambda/types"

	"github.com/falcosecurity/falco-talon/internal/events"
	"github.com/falcosecurity/falco-talon/internal/rules"
	"github.com/falcosecurity/falco-talon/utils"
)

type mockLambdaClient struct {
	lastInput     *lambda.InvokeInput
	functionError *string
	payload       []byte
	statusCode    int32
}

func (m *mockLambdaClient) Invoke(_ context.Context, params *lambda.InvokeInput, _ ...func(*lambda.Options)) (*lambda.InvokeOutput, error) {
	m.lastInput = params
	return &lambda.InvokeOutput{
		StatusCode:    m.statusCode,
		FunctionError: m.functionError,
		Payload:       m.payload,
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

			logLine, data, err := (Actionner{invoker: mock}).Run(event, action)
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

func TestRunFunctionError(t *testing.T) {
	tests := []struct {
		functionError  *string
		name           string
		wantStatus     string
		wantErrContain string
		payload        []byte
		statusCode     int32
		wantErr        bool
	}{
		{
			name:           "RequestResponse with Unhandled FunctionError reports failure",
			statusCode:     http.StatusOK,
			functionError:  aws.String("Unhandled"),
			payload:        []byte(`{"errorMessage":"boom","errorType":"RuntimeError"}`),
			wantStatus:     utils.FailureStr,
			wantErr:        true,
			wantErrContain: "Unhandled",
		},
		{
			name:           "RequestResponse with Handled FunctionError reports failure",
			statusCode:     http.StatusOK,
			functionError:  aws.String("Handled"),
			payload:        []byte(`{"errorMessage":"bad input"}`),
			wantStatus:     utils.FailureStr,
			wantErr:        true,
			wantErrContain: "Handled",
		},
		{
			name:          "RequestResponse with nil FunctionError reports success",
			statusCode:    http.StatusOK,
			functionError: nil,
			payload:       []byte(`{"ok":true}`),
			wantStatus:    utils.SuccessStr,
			wantErr:       false,
		},
		{
			name:          "RequestResponse with empty FunctionError reports success",
			statusCode:    http.StatusOK,
			functionError: aws.String(""),
			payload:       []byte(`{"ok":true}`),
			wantStatus:    utils.SuccessStr,
			wantErr:       false,
		},
	}

	action := &rules.Action{
		Parameters: map[string]any{
			"aws_lambda_name":            "test-fn",
			"aws_lambda_invocation_type": "RequestResponse",
		},
	}
	event := &events.Event{Rule: "test-rule"}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := Actionner{
				invoker: &mockLambdaClient{
					statusCode:    tc.statusCode,
					functionError: tc.functionError,
					payload:       tc.payload,
				},
			}
			logLine, _, err := a.Run(event, action)

			if logLine.Status != tc.wantStatus {
				t.Errorf("Status = %q, want %q", logLine.Status, tc.wantStatus)
			}
			if (err != nil) != tc.wantErr {
				t.Errorf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if tc.wantErrContain != "" {
				if !strings.Contains(logLine.Error, tc.wantErrContain) {
					t.Errorf("LogLine.Error = %q, want it to contain %q", logLine.Error, tc.wantErrContain)
				}
				if err != nil && !strings.Contains(err.Error(), tc.wantErrContain) {
					t.Errorf("err.Error() = %q, want it to contain %q", err.Error(), tc.wantErrContain)
				}
			}
			if logLine.Output != string(tc.payload) {
				t.Errorf("LogLine.Output = %q, want %q", logLine.Output, string(tc.payload))
			}
		})
	}
}

func TestInformationUseContext(t *testing.T) {
	info := Actionner{}.Information()
	if info.UseContext != UseContext {
		t.Fatalf("Information().UseContext = %v, want %v", info.UseContext, UseContext)
	}
}

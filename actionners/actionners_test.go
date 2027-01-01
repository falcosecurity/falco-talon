package actionners

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/falcosecurity/falco-talon/configuration"
	"github.com/falcosecurity/falco-talon/internal/events"
	"github.com/falcosecurity/falco-talon/internal/models"
	"github.com/falcosecurity/falco-talon/internal/nats"
	"github.com/falcosecurity/falco-talon/internal/otlp/metrics"
	"github.com/falcosecurity/falco-talon/internal/otlp/traces"
	"github.com/falcosecurity/falco-talon/internal/rules"
	"github.com/falcosecurity/falco-talon/notifiers"
	"github.com/falcosecurity/falco-talon/utils"
)

type requireOutputActionnerStub struct{}

func (a requireOutputActionnerStub) Init() error { return nil }

func (a requireOutputActionnerStub) Run(_ *events.Event, _ *rules.Action) (utils.LogLine, *models.Data, error) {
	return utils.LogLine{Status: utils.SuccessStr}, &models.Data{
		Name:    "artifact.txt",
		Objects: map[string]string{"pod": "demo"},
		Bytes:   []byte("payload"),
	}, nil
}

func (a requireOutputActionnerStub) CheckParameters(_ *rules.Action) error { return nil }

func (a requireOutputActionnerStub) Checks(_ *events.Event, _ *rules.Action) error { return nil }

func (a requireOutputActionnerStub) Information() models.Information {
	return models.Information{
		Name:          "stub",
		FullName:      "tests:stub",
		Category:      "tests",
		RequireOutput: true,
	}
}

func (a requireOutputActionnerStub) Parameters() models.Parameters { return nil }

func TestRunActionReturnsOutputCheckErrors(t *testing.T) {
	configuration.CreateConfiguration("")
	metrics.Init()
	shutdown, err := traces.SetupOTelSDK(context.Background())
	if err != nil {
		t.Fatalf("setup traces: %v", err)
	}
	t.Cleanup(func() {
		_ = shutdown(context.Background())
	})

	previousEnabled := enabledActionners
	enabledActionners = &Actionners{requireOutputActionnerStub{}}
	t.Cleanup(func() {
		enabledActionners = previousEnabled
	})

	action := &rules.Action{
		Name:         "capture",
		Actionner:    "tests:stub",
		Continue:     falseStr,
		IgnoreErrors: falseStr,
		Output: rules.Output{
			Target: "local:file",
			Parameters: map[string]any{
				"destination": t.TempDir() + "/missing",
			},
		},
	}
	rule := &rules.Rule{Name: "rule"}
	event := &events.Event{Output: "event", TraceID: "trace-id"}

	err = runAction(context.Background(), rule, action, event)
	if err == nil {
		t.Fatal("expected output checks failure to be returned")
	}

	if !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("expected missing destination error, got %v", err)
	}
}

type captureEventActionnerStub struct {
	received *events.Event
}

func (a *captureEventActionnerStub) Init() error { return nil }

func (a *captureEventActionnerStub) Run(event *events.Event, _ *rules.Action) (utils.LogLine, *models.Data, error) {
	a.received = event
	return utils.LogLine{Status: utils.SuccessStr}, nil, nil
}

func (a *captureEventActionnerStub) CheckParameters(_ *rules.Action) error { return nil }

func (a *captureEventActionnerStub) Checks(_ *events.Event, _ *rules.Action) error { return nil }

func (a *captureEventActionnerStub) Information() models.Information {
	return models.Information{
		Name:     "capture",
		FullName: "tests:capture",
		Category: "tests",
	}
}

func (a *captureEventActionnerStub) Parameters() models.Parameters { return nil }

func TestHandleEventPreservesLargeOutputFieldNumbers(t *testing.T) {
	configuration.CreateConfiguration("")
	metrics.Init()
	shutdown, err := traces.SetupOTelSDK(context.Background())
	if err != nil {
		t.Fatalf("setup traces: %v", err)
	}
	t.Cleanup(func() {
		_ = shutdown(context.Background())
	})

	stub := &captureEventActionnerStub{}
	previousEnabled := enabledActionners
	previousDefault := defaultActionners
	enabledActionners = &Actionners{stub}
	defaultActionners = &Actionners{stub}
	t.Cleanup(func() {
		enabledActionners = previousEnabled
		defaultActionners = previousDefault
	})

	rulesFile := filepath.Join(t.TempDir(), "rules.yaml")
	rulesYAML := `
- action: Capture event
  actionner: tests:capture
- rule: Match large UID
  match:
    rules:
      - Large UID alert
    output_fields:
      - user.uid=1000680000
  actions:
    - action: Capture event
`
	if err := os.WriteFile(rulesFile, []byte(rulesYAML), 0o600); err != nil {
		t.Fatalf("write rules: %v", err)
	}
	if rules.ParseRules([]string{rulesFile}) == nil {
		t.Fatal("failed to parse test rules")
	}

	// Null and empty payloads should be ignored without panicking.
	handleEvent(configuration.GetConfiguration(), nats.MessageWithContext{
		Ctx:  context.Background(),
		Data: []byte("null"),
	})
	handleEvent(configuration.GetConfiguration(), nats.MessageWithContext{
		Ctx:  context.Background(),
		Data: []byte("{}"),
	})
	if stub.received != nil {
		t.Fatalf("expected no match for null/empty payloads, got %+v", stub.received)
	}

	payload := []byte(`{
		"rule": "Large UID alert",
		"priority": "Warning",
		"source": "syscall",
		"output": "test output",
		"output_fields": {
			"user.uid": 1000680000,
			"proc.pid": 1234567,
			"evt.time": 1766945163123456789
		}
	}`)
	handleEvent(configuration.GetConfiguration(), nats.MessageWithContext{
		Ctx:  context.Background(),
		Data: payload,
	})

	if stub.received == nil {
		t.Fatal("expected rule matching user.uid=1000680000 to trigger, but actionner was not called")
	}
	if got := fmt.Sprintf("%v", stub.received.OutputFields["proc.pid"]); got != "1234567" {
		t.Fatalf("expected proc.pid=1234567, got %q", got)
	}
	if got := fmt.Sprintf("%v", stub.received.OutputFields["evt.time"]); got != "1766945163123456789" {
		t.Fatalf("expected evt.time=1766945163123456789, got %q", got)
	}
}

type logLineActionnerStub struct {
	log utils.LogLine
}

func (a logLineActionnerStub) Init() error { return nil }

func (a logLineActionnerStub) Run(_ *events.Event, _ *rules.Action) (utils.LogLine, *models.Data, error) {
	return a.log, nil, nil
}

func (a logLineActionnerStub) CheckParameters(_ *rules.Action) error { return nil }

func (a logLineActionnerStub) Checks(_ *events.Event, _ *rules.Action) error { return nil }

func (a logLineActionnerStub) Information() models.Information {
	return models.Information{
		Name:     "logline",
		FullName: "tests:logline",
		Category: "tests",
	}
}

func (a logLineActionnerStub) Parameters() models.Parameters { return nil }

type captureNotifierStub struct {
	ch chan utils.LogLine
}

func (n captureNotifierStub) Init(_ map[string]any) error { return nil }

func (n captureNotifierStub) Run(log utils.LogLine) error {
	n.ch <- log
	return nil
}

func (n captureNotifierStub) Information() models.Information {
	return models.Information{Name: "capture"}
}

func (n captureNotifierStub) Parameters() models.Parameters { return nil }

func TestRunActionPreservesStatusAndResult(t *testing.T) {
	configuration.CreateConfiguration("")
	metrics.Init()
	shutdown, err := traces.SetupOTelSDK(context.Background())
	if err != nil {
		t.Fatalf("setup traces: %v", err)
	}
	t.Cleanup(func() {
		_ = shutdown(context.Background())
	})

	tests := []struct {
		name       string
		wantStatus string
		wantOutput string
		wantResult string
		returned   utils.LogLine
	}{
		{
			name:       "ignored status with output",
			returned:   utils.LogLine{Status: "ignored", Output: "no matching PDB"},
			wantStatus: "ignored",
			wantOutput: "no matching PDB",
		},
		{
			name:       "ignored status with result",
			returned:   utils.LogLine{Status: "ignored", Result: "the pod 'demo' in the namespace 'default' belongs to a DaemonSet and will be ignored."},
			wantStatus: "ignored",
			wantResult: "the pod 'demo' in the namespace 'default' belongs to a DaemonSet and will be ignored.",
		},
		{
			name:       "empty status defaults to success",
			returned:   utils.LogLine{Output: "done"},
			wantStatus: utils.SuccessStr,
			wantOutput: "done",
		},
		{
			name:       "explicit success status preserved",
			returned:   utils.LogLine{Status: utils.SuccessStr, Output: "terminated"},
			wantStatus: utils.SuccessStr,
			wantOutput: "terminated",
		},
	}

	ch := make(chan utils.LogLine, 1)
	defaultNotifiers := notifiers.ListDefaultNotifiers()
	previousNotifiers := append(notifiers.Notifiers(nil), *defaultNotifiers...)
	defaultNotifiers.Add(captureNotifierStub{ch: ch})
	t.Cleanup(func() {
		*defaultNotifiers = previousNotifiers
	})

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			previousEnabled := enabledActionners
			enabledActionners = &Actionners{logLineActionnerStub{log: tc.returned}}
			t.Cleanup(func() {
				enabledActionners = previousEnabled
			})

			action := &rules.Action{
				Name:         "test-action",
				Actionner:    "tests:logline",
				Continue:     falseStr,
				IgnoreErrors: falseStr,
			}
			rule := &rules.Rule{
				Name:      "test-rule",
				Notifiers: []string{"capture"},
			}
			event := &events.Event{Output: "event", TraceID: "trace-id"}

			if err := runAction(context.Background(), rule, action, event); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			var got utils.LogLine
			select {
			case got = <-ch:
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for notifier")
			}

			if got.Status != tc.wantStatus {
				t.Errorf("log.Status = %q, want %q", got.Status, tc.wantStatus)
			}
			if got.Output != tc.wantOutput {
				t.Errorf("log.Output = %q, want %q", got.Output, tc.wantOutput)
			}
			if got.Result != tc.wantResult {
				t.Errorf("log.Result = %q, want %q", got.Result, tc.wantResult)
			}
		})
	}
}

package actionners

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/falcosecurity/falco-talon/configuration"
	"github.com/falcosecurity/falco-talon/internal/events"
	"github.com/falcosecurity/falco-talon/internal/models"
	"github.com/falcosecurity/falco-talon/internal/nats"
	"github.com/falcosecurity/falco-talon/internal/otlp/metrics"
	"github.com/falcosecurity/falco-talon/internal/otlp/traces"
	"github.com/falcosecurity/falco-talon/internal/rules"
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

func TestDefaultActionnersUseContext(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{name: "kubernetes:exec", want: true},
		{name: "kubernetes:script", want: true},
		{name: "kubernetes:download", want: true},
		{name: "aws:lambda", want: true},
		{name: "gcp:function", want: true},
		{name: "kubernetes:terminate", want: false},
		{name: "kubernetes:evict", want: false},
	}

	defaults := ListDefaultActionners()
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := defaults.FindActionner(tc.name)
			if a == nil {
				t.Fatalf("actionner %q not found in ListDefaultActionners()", tc.name)
			}
			if got := a.Information().UseContext; got != tc.want {
				t.Fatalf("%s Information().UseContext = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

func TestKubernetesContextActionnersDeclareNodePermission(t *testing.T) {
	const nodeRule = `- apiGroups:
  - ""
  resources:
  - nodes
  verbs:
  - get
`

	defaults := ListDefaultActionners()
	for _, name := range []string{"kubernetes:exec", "kubernetes:script", "kubernetes:download"} {
		t.Run(name, func(t *testing.T) {
			a := defaults.FindActionner(name)
			if a == nil {
				t.Fatalf("actionner %q not found in ListDefaultActionners()", name)
			}
			if got := a.Information().Permissions; !strings.Contains(got, nodeRule) {
				t.Fatalf("the k8snode context needs get on nodes, missing from the permissions of %s:\n%s", name, got)
			}
		})
	}
}

type useContextActionnerStub struct {
	ran bool
}

func (a *useContextActionnerStub) Init() error { return nil }

func (a *useContextActionnerStub) Run(_ *events.Event, _ *rules.Action) (utils.LogLine, *models.Data, error) {
	a.ran = true
	return utils.LogLine{Status: utils.SuccessStr}, nil, nil
}

func (a *useContextActionnerStub) CheckParameters(_ *rules.Action) error { return nil }

func (a *useContextActionnerStub) Checks(_ *events.Event, _ *rules.Action) error { return nil }

func (a *useContextActionnerStub) Information() models.Information {
	return models.Information{
		Name:       "withcontext",
		FullName:   "tests:withcontext",
		Category:   "tests",
		UseContext: true,
	}
}

func (a *useContextActionnerStub) Parameters() models.Parameters { return nil }

func TestAddAdditionalContextsReportsUnknownContexts(t *testing.T) {
	configuration.CreateConfiguration("")
	metrics.Init()
	shutdown, err := traces.SetupOTelSDK(context.Background())
	if err != nil {
		t.Fatalf("setup traces: %v", err)
	}
	t.Cleanup(func() { _ = shutdown(context.Background()) })

	stub := &useContextActionnerStub{}
	previous := defaultActionners
	defaultActionners = &Actionners{stub}
	t.Cleanup(func() { defaultActionners = previous })

	action := &rules.Action{
		Name:               "with context",
		Actionner:          "tests:withcontext",
		AdditionalContexts: []string{"not-a-context"},
	}

	err = addAdditionalContexts(context.Background(), action, &events.Event{})
	if err == nil {
		t.Fatal("expected an error for an unknown context, got nil")
	}
	if !strings.Contains(err.Error(), "not-a-context") {
		t.Fatalf("expected the error to name the context, got %v", err)
	}
	if stub.ran {
		t.Fatal("addAdditionalContexts must not run the actionner")
	}
}

func TestAddAdditionalContextsIsANoOpWithoutContexts(t *testing.T) {
	configuration.CreateConfiguration("")
	metrics.Init()
	shutdown, err := traces.SetupOTelSDK(context.Background())
	if err != nil {
		t.Fatalf("setup traces: %v", err)
	}
	t.Cleanup(func() { _ = shutdown(context.Background()) })

	stub := &useContextActionnerStub{}
	previous := defaultActionners
	defaultActionners = &Actionners{stub}
	t.Cleanup(func() { defaultActionners = previous })

	action := &rules.Action{Name: "no context", Actionner: "tests:withcontext"}
	if err := addAdditionalContexts(context.Background(), action, &events.Event{}); err != nil {
		t.Fatalf("expected no error without additional contexts, got %v", err)
	}
}

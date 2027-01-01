package events

import (
	"encoding/json"
	"strings"
	"testing"
)

// A Falco alert is attacker-influenced JSON, so an output field can hold any
// type. The getters used to assert .(string) on the value directly, which
// panicked the (recover-less) consumer goroutine and took the whole process
// down on a single alert carrying a non-string value. These tests pin the
// guarded behavior.

func TestGetPodNameNonStringValueDoesNotPanic(t *testing.T) {
	var of map[string]any
	if err := json.Unmarshal([]byte(`{"k8s.pod.name": {"nested": "object"}}`), &of); err != nil {
		t.Fatalf("setup: %v", err)
	}
	e := &Event{OutputFields: of}

	// Before the fix this panicked with
	// "interface conversion: interface {} is map[string]interface {}, not string".
	if got := e.GetPodName(); got != "" {
		t.Fatalf("GetPodName() = %q, want empty string for a non-string field", got)
	}
}

func TestGetPodNameStringValue(t *testing.T) {
	e := &Event{OutputFields: map[string]any{"k8s.pod.name": "nginx"}}
	if got := e.GetPodName(); got != "nginx" {
		t.Fatalf("GetPodName() = %q, want %q", got, "nginx")
	}
}

func TestGetRemotePortAcceptsNumericValue(t *testing.T) {
	// Falco emits ports as JSON numbers. Depending on the decode path the value
	// arrives as json.Number (handler, UseNumber) or float64 (consumer,
	// plain json.Unmarshal); both must yield the port string, not a panic.
	t.Run("json.Number", func(t *testing.T) {
		e, err := DecodeEvent(strings.NewReader(`{"output_fields": {"fd.rport": 8080}}`))
		if err != nil {
			t.Fatalf("setup: %v", err)
		}
		if got := e.GetRemotePort(); got != "8080" {
			t.Fatalf("GetRemotePort() = %q, want %q", got, "8080")
		}
	})
	t.Run("float64", func(t *testing.T) {
		var of map[string]any
		if err := json.Unmarshal([]byte(`{"fd.rport": 8080}`), &of); err != nil {
			t.Fatalf("setup: %v", err)
		}
		e := &Event{OutputFields: of}
		if got := e.GetRemotePort(); got != "8080" {
			t.Fatalf("GetRemotePort() = %q, want %q", got, "8080")
		}
	})
}

func TestGetRemoteProtocolReadsSourceProtocol(t *testing.T) {
	// The second branch previously re-read fd.rproto, so an alert carrying only
	// the source protocol returned "". It should fall back to fd.sproto.
	e := &Event{OutputFields: map[string]any{"fd.sproto": "tcp"}}
	if got := e.GetRemoteProtocol(); got != "tcp" {
		t.Fatalf("GetRemoteProtocol() = %q, want %q", got, "tcp")
	}
}

func TestDecodeEventTrimsOutputPrefix(t *testing.T) {
	for _, priority := range []string{"Debug", "Info", "Informational", "Notice", "Warning", "Error", "Critical", "Alert", "Emergency"} {
		payload := `{"output":"10:20:30.123456789: ` + priority + ` A shell was spawned"}`
		e, err := DecodeEvent(strings.NewReader(payload))
		if err != nil {
			t.Fatalf("DecodeEvent() error = %v", err)
		}
		if want := "A shell was spawned"; e.Output != want {
			t.Errorf("%s: Output = %q, want %q", priority, e.Output, want)
		}
	}
}

func TestExpandVarsUsesTheEventFields(t *testing.T) {
	event := &Event{
		OutputFields: map[string]any{"fd.name": "/var/log/app.log", "proc.pid": 1234},
		Context:      map[string]any{"node.hostname": "node-1"},
		Priority:     "Warning",
		Rule:         "Some rule",
	}

	got := event.ExpandVars("${FD_NAME} ${PROC_PID} ${NODE_HOSTNAME} ${PRIORITY}")
	if want := "/var/log/app.log 1234 node-1 Warning"; got != want {
		t.Fatalf("expected %q, got %q", want, got)
	}
}

// TestExpandVarsDoesNotLeakBetweenEvents is the regression test: expanding for
// one event must leave nothing behind for the next one, which may be about a
// different pod and may not carry that field at all.
func TestExpandVarsDoesNotLeakBetweenEvents(t *testing.T) {
	first := &Event{OutputFields: map[string]any{"fd.name": "/tmp/attacker-controlled"}}
	if got := first.ExpandVars("${FD_NAME}"); got != "/tmp/attacker-controlled" {
		t.Fatalf("expected the field of the first event, got %q", got)
	}

	second := &Event{OutputFields: map[string]any{"k8s.pod.name": "other-pod"}}
	if got := second.ExpandVars("${FD_NAME}"); got != "" {
		t.Fatalf("expected an empty expansion for an event without fd.name, got %q", got)
	}
}

func TestExpandVarsFallsBackToTheProcessEnvironment(t *testing.T) {
	t.Setenv("TALON_TEST_OPERATOR_VAR", "from-the-environment")

	event := &Event{OutputFields: map[string]any{"fd.name": "/tmp/a"}}
	if got := event.ExpandVars("${TALON_TEST_OPERATOR_VAR}"); got != "from-the-environment" {
		t.Fatalf("expected the process environment to still be used, got %q", got)
	}
}

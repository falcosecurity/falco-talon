package notifiers

import (
	"context"
	"errors"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/falcosecurity/falco-talon/configuration"
	"github.com/falcosecurity/falco-talon/internal/events"
	"github.com/falcosecurity/falco-talon/internal/models"
	"github.com/falcosecurity/falco-talon/internal/otlp/metrics"
	"github.com/falcosecurity/falco-talon/internal/otlp/traces"
	"github.com/falcosecurity/falco-talon/internal/rules"
	"github.com/falcosecurity/falco-talon/utils"
)

type failingNotifier struct {
	Notifier
}

func (failingNotifier) Information() models.Information {
	return models.Information{Name: "failing"}
}

func (failingNotifier) Run(utils.LogLine) error {
	return errors.New("delivery failed")
}

func TestNotifyCountsFailures(t *testing.T) {
	configuration.CreateConfiguration("")
	registry := prometheus.NewRegistry()
	previous := prometheus.DefaultRegisterer
	prometheus.DefaultRegisterer = registry
	t.Cleanup(func() { prometheus.DefaultRegisterer = previous })
	metrics.Init()
	shutdown, err := traces.SetupOTelSDK(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = shutdown(context.Background()) })

	original := defaultNotifiers
	defaultNotifiers = &Notifiers{failingNotifier{}}
	t.Cleanup(func() { defaultNotifiers = original })
	rule := &rules.Rule{Notifiers: []string{"failing"}}
	for _, log := range []utils.LogLine{
		{Message: "action", Status: utils.SuccessStr},
		{Message: "output", OutputTarget: "file", Status: utils.SuccessStr},
	} {
		Notify(t.Context(), rule, &rules.Action{}, &events.Event{}, log)
	}

	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	var failures float64
	for _, family := range families {
		switch family.GetName() {
		case "falcosecurity_falco_talon_actions_total", "falcosecurity_falco_talon_outputs_total":
			t.Errorf("Notify incremented %s", family.GetName())
		case "falcosecurity_falco_talon_notifications_total":
			for _, sample := range family.GetMetric() {
				for _, label := range sample.GetLabel() {
					if label.GetName() == "status" && label.GetValue() == utils.FailureStr {
						failures += sample.GetCounter().GetValue()
					}
				}
			}
		}
	}
	if failures != 2 {
		t.Errorf("failed notifications = %v, want 2", failures)
	}
}

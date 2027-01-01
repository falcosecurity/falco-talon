// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/falcosecurity/falco-talon/internal/events"
)

func TestExtractActionsRulesReportsTheBrokenFileName(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	validRulesFile := filepath.Join(tmpDir, "valid-rules.yaml")
	if err := os.WriteFile(validRulesFile, []byte(`
- rule: valid
  description: valid rule
  actions: []
  notifiers: []
  match: {}
`), 0o600); err != nil {
		t.Fatalf("write valid rules file: %v", err)
	}

	brokenRulesFile := filepath.Join(tmpDir, "broken-rules.yaml")
	if err := os.WriteFile(brokenRulesFile, []byte(`
- rule: broken
  description: [
`), 0o600); err != nil {
		t.Fatalf("write broken rules file: %v", err)
	}

	_, _, err := extractActionsRules([]string{validRulesFile, brokenRulesFile})
	if err == nil {
		t.Fatal("expected invalid YAML to return an error")
	}

	if !strings.Contains(err.Error(), brokenRulesFile) {
		t.Fatalf("expected error to mention %q, got %q", brokenRulesFile, err.Error())
	}
}

func TestExtractActionsRulesMergesOutputParametersIntoActionsWithoutPanicking(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	baseRulesFile := filepath.Join(tmpDir, "base-rules.yaml")
	if err := os.WriteFile(baseRulesFile, []byte(`
- action: Capture logs
  actionner: kubernetes:log
`), 0o600); err != nil {
		t.Fatalf("write base rules file: %v", err)
	}

	overrideRulesFile := filepath.Join(tmpDir, "override-rules.yaml")
	if err := os.WriteFile(overrideRulesFile, []byte(`
- action: Capture logs
  output:
    target: aws:s3
    parameters:
      bucket: base-bucket

- rule: Repro
  match:
    rules:
      - Test
  actions:
    - action: Capture logs
  notifiers: []
`), 0o600); err != nil {
		t.Fatalf("write override rules file: %v", err)
	}

	actions, rules, err := extractActionsRules([]string{baseRulesFile, overrideRulesFile})
	if err != nil {
		t.Fatalf("extract rules: %v", err)
	}

	if len(*actions) != 1 {
		t.Fatalf("expected 1 merged action, got %d", len(*actions))
	}

	action := (*actions)[0]
	if action.Output.Target != "aws:s3" {
		t.Fatalf("expected merged output target %q, got %q", "aws:s3", action.Output.Target)
	}

	if got := action.Output.Parameters["bucket"]; got != "base-bucket" {
		t.Fatalf("expected merged output bucket %q, got %#v", "base-bucket", got)
	}

	if len(*rules) != 1 {
		t.Fatalf("expected 1 rule, got %d", len(*rules))
	}
}

func TestParseRulesKeepsOutputFieldsWithOperatorsInTheValue(t *testing.T) {
	tests := []struct {
		name      string
		condition string
		value     string
		matches   bool
	}{
		{"equal, same value", `proc.cmdline="curl --max-time=5 evil.com"`, "curl --max-time=5 evil.com", true},
		{"equal, other value", `proc.cmdline="curl --max-time=5 evil.com"`, "nginx -g daemon off", false},
		{"equal, != in the value", `proc.cmdline="test a!=b"`, "test a!=b", true},
		{"equal, != in the value, other value", `proc.cmdline="test a!=b"`, "nginx", false},
		{"equal, ! in the value", `proc.cmdline="echo hi!"`, "echo hi!", true},
		{"not equal, same value", `proc.cmdline!="java -Denv=prod"`, "java -Denv=prod", false},
		{"not equal, other value", `proc.cmdline!="java -Denv=prod"`, "nginx", true},
		{"two conditions, second one is false", `proc.cmdline="java -Denv=prod", k8s.ns.name=other`, "java -Denv=prod", false},
		{"two conditions, both are true", `proc.cmdline="java -Denv=prod", k8s.ns.name=shop`, "java -Denv=prod", true},
		{"empty value", `proc.cmdline=`, "", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rulesFile := filepath.Join(t.TempDir(), "rules.yaml")
			if err := os.WriteFile(rulesFile, []byte(`
- rule: Repro
  match:
    output_fields:
      - '`+tt.condition+`'
  actions:
    - action: Terminate
      actionner: kubernetes:terminate
`), 0o600); err != nil {
				t.Fatalf("write rules file: %v", err)
			}

			parsed := ParseRules([]string{rulesFile})
			if parsed == nil {
				t.Fatal("expected the rule to be valid")
			}

			event := &events.Event{OutputFields: map[string]any{"proc.cmdline": tt.value, "k8s.ns.name": "shop"}}
			if got := (*parsed)[0].CompareRule(event); got != tt.matches {
				t.Fatalf("condition %s, value %q: expected match %v, got %v", tt.condition, tt.value, tt.matches, got)
			}
		})
	}
}

func TestParseRulesAcceptsFalcoTagsWithHyphens(t *testing.T) {
	tmpDir := t.TempDir()

	rulesFile := filepath.Join(tmpDir, "rules.yaml")
	if err := os.WriteFile(rulesFile, []byte(`
- rule: Clear Log Activities
  match:
    tags:
      - NIST_800-53_AU-10
  actions:
    - action: Terminate
      actionner: kubernetes:terminate
`), 0o600); err != nil {
		t.Fatalf("write rules file: %v", err)
	}

	parsed := ParseRules([]string{rulesFile})
	if parsed == nil {
		t.Fatal("expected rules with the hyphenated Falco tag NIST_800-53_AU-10 to be valid")
	}

	event := &events.Event{Tags: []any{"maturity_stable", "T1070", "NIST_800-53_AU-10"}}
	if !(*parsed)[0].CompareRule(event) {
		t.Fatal("expected the rule to match an event carrying the tag")
	}
}

func TestParseRulesAcceptsFalcoOutputFieldKeys(t *testing.T) {
	keys := []string{
		"proc.name",
		"proc.aname[2]",
		"container.start_ts",
		"proc.exe_ino.ctime",
		"k8s.ns.label[my-label]",
		"k8s.pod.label[app.kubernetes.io/name]",
		"container.mount[/usr/*]",
		"container.mount[/data/my vol]",
		"jevt.value[/requestObject/metadata/annotations/app.kubernetes.io~1name]",
	}

	for _, key := range keys {
		for _, comparator := range []string{"=", "!="} {
			t.Run(key+comparator, func(t *testing.T) {
				rulesFile := filepath.Join(t.TempDir(), "rules.yaml")
				if err := os.WriteFile(rulesFile, []byte(`
- rule: Repro
  match:
    output_fields:
      - '`+key+comparator+`foo'
  actions:
    - action: Terminate
      actionner: kubernetes:terminate
`), 0o600); err != nil {
					t.Fatalf("write rules file: %v", err)
				}

				parsed := ParseRules([]string{rulesFile})
				if parsed == nil {
					t.Fatalf("expected the output field key %s to be valid", key)
				}

				for _, value := range []string{"foo", "bar"} {
					event := &events.Event{OutputFields: map[string]any{key: value}}
					want := (value == "foo") == (comparator == "=")
					if got := (*parsed)[0].CompareRule(event); got != want {
						t.Fatalf("value %q: expected match %v, got %v", value, want, got)
					}
				}
			})
		}
	}
}

func TestParseRulesRejectsWrongOutputFieldKeys(t *testing.T) {
	for _, condition := range []string{"proc.name", "proc.name>foo", "proc name=foo", "proc.*=foo", "proc-name=foo", "proc.aname[2=foo", "container.mount[/data/a=b]=foo", "container.mount[/data/a=b]!=foo"} {
		t.Run(condition, func(t *testing.T) {
			rulesFile := filepath.Join(t.TempDir(), "rules.yaml")
			if err := os.WriteFile(rulesFile, []byte(`
- rule: Repro
  match:
    output_fields:
      - '`+condition+`'
  actions:
    - action: Terminate
      actionner: kubernetes:terminate
`), 0o600); err != nil {
				t.Fatalf("write rules file: %v", err)
			}

			if ParseRules([]string{rulesFile}) != nil {
				t.Fatalf("expected the condition %s to be rejected", condition)
			}
		})
	}
}

func TestExtractActionsRulesKeepsListParametersFlatWhenOverridden(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	baseRulesFile := filepath.Join(tmpDir, "base-rules.yaml")
	if err := os.WriteFile(baseRulesFile, []byte(`
- action: Disable outbound connections
  actionner: kubernetes:networkpolicy
  parameters:
    allow_namespaces:
      - default
  output:
    target: aws:s3
    parameters:
      bucket: base-bucket
`), 0o600); err != nil {
		t.Fatalf("write base rules file: %v", err)
	}

	overrideRulesFile := filepath.Join(tmpDir, "override-rules.yaml")
	if err := os.WriteFile(overrideRulesFile, []byte(`
- action: Disable outbound connections
  parameters:
    allow_cidr:
      - 192.168.0.0/16
      - 172.16.0.0/12
  output:
    parameters:
      tags:
        - talon
`), 0o600); err != nil {
		t.Fatalf("write override rules file: %v", err)
	}

	actions, _, err := extractActionsRules([]string{baseRulesFile, overrideRulesFile})
	if err != nil {
		t.Fatalf("extract rules: %v", err)
	}

	action := (*actions)[0]

	cidr, ok := action.Parameters["allow_cidr"].([]any)
	if !ok || len(cidr) != 2 || cidr[0] != "192.168.0.0/16" || cidr[1] != "172.16.0.0/12" {
		t.Fatalf("expected allow_cidr to be [192.168.0.0/16 172.16.0.0/12], got %#v", action.Parameters["allow_cidr"])
	}

	tags, ok := action.Output.Parameters["tags"].([]any)
	if !ok || len(tags) != 1 || tags[0] != "talon" {
		t.Fatalf("expected output tags to be [talon], got %#v", action.Output.Parameters["tags"])
	}
}

func TestExtractActionsRulesKeepsPriorityAndSourceWhenOverrideOmitsThem(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	baseRulesFile := filepath.Join(tmpDir, "base-rules.yaml")
	if err := os.WriteFile(baseRulesFile, []byte(`
- rule: Repro
  match:
    rules:
      - Test
    priority: ">=Critical"
    source: syscall
  actions:
    - action: Terminate Pod
      actionner: kubernetes:terminate
`), 0o600); err != nil {
		t.Fatalf("write base rules file: %v", err)
	}

	overrideRulesFile := filepath.Join(tmpDir, "override-rules.yaml")
	if err := os.WriteFile(overrideRulesFile, []byte(`
- rule: Repro
  notifiers:
    - webhook
`), 0o600); err != nil {
		t.Fatalf("write override rules file: %v", err)
	}

	_, rules, err := extractActionsRules([]string{baseRulesFile, overrideRulesFile})
	if err != nil {
		t.Fatalf("extract rules: %v", err)
	}

	if len(*rules) != 1 {
		t.Fatalf("expected 1 rule, got %d", len(*rules))
	}

	rule := (*rules)[0]
	if rule.Match.Priority != ">=Critical" {
		t.Fatalf("expected priority %q to be kept, got %q", ">=Critical", rule.Match.Priority)
	}

	if rule.Match.Source != "syscall" {
		t.Fatalf("expected source %q to be kept, got %q", "syscall", rule.Match.Source)
	}

	if len(rule.Notifiers) != 1 || rule.Notifiers[0] != "webhook" {
		t.Fatalf("expected override notifier to be appended, got %#v", rule.Notifiers)
	}
}

func TestParseRulesKeepsOverriddenMapParameterKeys(t *testing.T) {
	rulesFile := filepath.Join(t.TempDir(), "rules.yaml")
	if err := os.WriteFile(rulesFile, []byte(`
- action: Labelize Pod
  actionner: kubernetes:labelize
  parameters:
    labels:
      env: prod
      team: sec
      note: default
  output:
    target: aws:s3
    parameters:
      tags:
        env: prod
        owner: platform

- rule: Override Map Keys
  match:
    rules:
      - Test
  actions:
    - action: Labelize Pod
      parameters:
        labels:
          env: staging
          note: ""
          extra: yes
      output:
        parameters:
          tags:
            env: staging
            extra: yes
`), 0o600); err != nil {
		t.Fatalf("write rules file: %v", err)
	}

	parsed := ParseRules([]string{rulesFile})
	if parsed == nil || len(*parsed) != 1 {
		t.Fatalf("expected 1 parsed rule, got %#v", parsed)
	}

	action := (*parsed)[0].Actions[0]

	labels, ok := action.Parameters["labels"].(map[string]any)
	if !ok {
		t.Fatalf("expected parameters.labels to be a map, got %#v", action.Parameters["labels"])
	}
	if labels["env"] != "staging" {
		t.Fatalf("expected parameters.labels[env] to stay %q, got %#v", "staging", labels["env"])
	}
	if labels["note"] != "" {
		t.Fatalf("expected parameters.labels[note] to stay %q, got %#v", "", labels["note"])
	}
	if labels["team"] != "sec" {
		t.Fatalf("expected parameters.labels[team] to be inherited as %q, got %#v", "sec", labels["team"])
	}
	if labels["extra"] != "yes" {
		t.Fatalf("expected parameters.labels[extra] to be %q, got %#v", "yes", labels["extra"])
	}

	tags, ok := action.Output.Parameters["tags"].(map[string]any)
	if !ok {
		t.Fatalf("expected output.parameters.tags to be a map, got %#v", action.Output.Parameters["tags"])
	}
	if tags["env"] != "staging" {
		t.Fatalf("expected output.parameters.tags[env] to stay %q, got %#v", "staging", tags["env"])
	}
	if tags["owner"] != "platform" {
		t.Fatalf("expected output.parameters.tags[owner] to be inherited as %q, got %#v", "platform", tags["owner"])
	}
	if tags["extra"] != "yes" {
		t.Fatalf("expected output.parameters.tags[extra] to be %q, got %#v", "yes", tags["extra"])
	}
}

func TestParseRulesInheritsOutputMapParametersWithoutPanicking(t *testing.T) {
	rulesFile := filepath.Join(t.TempDir(), "rules.yaml")
	if err := os.WriteFile(rulesFile, []byte(`
- action: Capture Logs
  actionner: kubernetes:log
  parameters:
    labels:
      env: prod
  output:
    target: aws:s3
    parameters:
      tags:
        env: prod
        owner: platform

- rule: Inherit Output Map
  match:
    rules:
      - Test
  actions:
    - action: Capture Logs
`), 0o600); err != nil {
		t.Fatalf("write rules file: %v", err)
	}

	parsed := ParseRules([]string{rulesFile})
	if parsed == nil || len(*parsed) != 1 {
		t.Fatalf("expected 1 parsed rule, got %#v", parsed)
	}

	action := (*parsed)[0].Actions[0]

	labels, ok := action.Parameters["labels"].(map[string]any)
	if !ok || labels["env"] != "prod" {
		t.Fatalf("expected inherited parameters.labels[env]=prod, got %#v", action.Parameters["labels"])
	}

	tags, ok := action.Output.Parameters["tags"].(map[string]any)
	if !ok || tags["env"] != "prod" || tags["owner"] != "platform" {
		t.Fatalf("expected inherited output.parameters.tags={env:prod owner:platform}, got %#v", action.Output.Parameters["tags"])
	}
}

func TestParseRulesDoesNotPublishTheRules(t *testing.T) {
	previous := GetRules()

	rulesFile := filepath.Join(t.TempDir(), "rules.yaml")
	if err := os.WriteFile(rulesFile, []byte(`
- action: Terminate Pod
  actionner: kubernetes:terminate

- rule: Not published by ParseRules
  match:
    rules:
      - Test
  actions:
    - action: Terminate Pod
`), 0o600); err != nil {
		t.Fatalf("write rules file: %v", err)
	}

	parsed := ParseRules([]string{rulesFile})
	if parsed == nil || len(*parsed) != 1 {
		t.Fatalf("expected 1 parsed rule, got %#v", parsed)
	}

	if GetRules() != previous {
		t.Fatal("ParseRules must not publish the rules, SetRules does")
	}

	SetRules(parsed)
	t.Cleanup(func() { SetRules(previous) })

	if GetRules() != parsed {
		t.Fatal("expected SetRules to publish the parsed rules")
	}
}

func TestRulesAccessIsSynchronized(t *testing.T) {
	previous := GetRules()
	t.Cleanup(func() { SetRules(previous) })

	first := &[]*Rule{{Name: "first"}}
	second := &[]*Rule{{Name: "second"}}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			if i%2 == 0 {
				SetRules(first)
			} else {
				SetRules(second)
			}
		}(i)
		go func() {
			defer wg.Done()
			if r := GetRules(); r == nil {
				t.Error("GetRules returned nil")
			}
		}()
	}
	wg.Wait()
}

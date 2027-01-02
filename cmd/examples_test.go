package cmd

import (
	"strings"
	"testing"

	yaml "gopkg.in/yaml.v3"

	"github.com/falcosecurity/falco-talon/actionners"
	ruleengine "github.com/falcosecurity/falco-talon/internal/rules"
	"github.com/falcosecurity/falco-talon/outputs"
)

// parseExample checks the example is printed as a block by the list commands, then loads it
// the way it is used once copied in the actions of a rule.
func parseExample(t *testing.T, example string) *ruleengine.Action {
	t.Helper()

	printed, err := yaml.Marshal(map[string]string{"example": example})
	if err != nil {
		t.Fatalf("marshal the example: %v", err)
	}
	if !strings.HasPrefix(string(printed), "example: |") {
		t.Errorf("the example is printed as an escaped string:\n%s", printed)
	}

	var actions []*ruleengine.Action
	if err = yaml.Unmarshal([]byte(example), &actions); err != nil {
		t.Fatalf("the example is not a valid list of actions: %v", err)
	}
	if len(actions) != 1 {
		t.Fatalf("expected 1 action in the example, got %d", len(actions))
	}

	if !validateRules(&[]*ruleengine.Rule{{Name: "example", Actions: actions}}) {
		t.Errorf("the example is rejected by the validation of the rules:\n%s", example)
	}

	return actions[0]
}

func TestActionnersExamplesAreValid(t *testing.T) {
	for _, actionner := range *actionners.ListDefaultActionners() {
		info := actionner.Information()
		t.Run(info.FullName, func(t *testing.T) {
			action := parseExample(t, info.Example)
			if got := action.GetActionner(); got != info.FullName {
				t.Errorf("the example uses the actionner %q, want %q", got, info.FullName)
			}
		})
	}
}

func TestOutputsExamplesAreValid(t *testing.T) {
	for _, output := range *outputs.ListDefaultOutputs() {
		info := output.Information()
		t.Run(info.FullName, func(t *testing.T) {
			action := parseExample(t, info.Example)
			if got := action.Output.Target; got != info.FullName {
				t.Errorf("the example uses the target %q, want %q", got, info.FullName)
			}
		})
	}
}

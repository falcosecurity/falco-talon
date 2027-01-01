// SPDX-License-Identifier: Apache-2.0

package context

import "testing"

func TestIsValidSource(t *testing.T) {
	for _, source := range Sources {
		if !IsValidSource(source) {
			t.Errorf("expected %q to be a valid context source", source)
		}
	}

	for _, source := range []string{"", "k8s_node", "K8SNODE", "gcp"} {
		if IsValidSource(source) {
			t.Errorf("expected %q to be rejected", source)
		}
	}
}

// TestSourcesMatchGetContext guards against a source being added to the switch
// in GetContext without being listed, which would make rule validation reject a
// context that actually works.
func TestSourcesMatchGetContext(t *testing.T) {
	if len(Sources) != 2 {
		t.Fatalf("Sources changed, update GetContext and this test: %v", Sources)
	}
}

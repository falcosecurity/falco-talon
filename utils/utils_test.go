package utils

import "testing"

func TestSetFieldsSetsMapStringFieldFromMapAny(t *testing.T) {
	type parameters struct {
		CustomHeaders map[string]string `field:"custom_headers"`
	}

	result := SetFields(&parameters{}, map[string]any{
		"custom_headers": map[string]any{
			"Authorization": "Bearer token",
			"X-Retry":       3,
		},
	}).(*parameters)

	if len(result.CustomHeaders) != 2 {
		t.Fatalf("expected 2 headers, got %d", len(result.CustomHeaders))
	}

	if got := result.CustomHeaders["Authorization"]; got != "Bearer token" {
		t.Fatalf("expected Authorization header to be preserved, got %q", got)
	}

	if got := result.CustomHeaders["X-Retry"]; got != "3" {
		t.Fatalf("expected X-Retry header to be stringified, got %q", got)
	}
}

func TestSetFieldsSetsMapStringFieldFromMapString(t *testing.T) {
	type parameters struct {
		CustomHeaders map[string]string `field:"custom_headers"`
	}

	result := SetFields(&parameters{}, map[string]any{
		"custom_headers": map[string]string{
			"X-Test": "value",
		},
	}).(*parameters)

	if got := result.CustomHeaders["X-Test"]; got != "value" {
		t.Fatalf("expected X-Test header to be preserved, got %q", got)
	}
}

func TestHostCIDR(t *testing.T) {
	for ip, want := range map[string]string{
		"203.0.113.7":        "203.0.113.7/32",
		"2001:db8::1":        "2001:db8::1/128",
		"::ffff:203.0.113.7": "203.0.113.7/32",
	} {
		got, err := HostCIDR(ip)
		if err != nil {
			t.Errorf("HostCIDR(%q): %v", ip, err)
		}
		if got != want {
			t.Errorf("HostCIDR(%q) = %q, want %q", ip, got, want)
		}
	}

	for _, ip := range []string{"", "example.com", "203.0.113.0/24"} {
		if got, err := HostCIDR(ip); err == nil {
			t.Errorf("HostCIDR(%q) = %q, want an error", ip, got)
		}
	}
}

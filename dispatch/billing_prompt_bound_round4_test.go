package dispatch

import "testing"

// Round 4 (TOKSPEC 1): a profile spec's prompt_template_overhead_tokens replaces the 64-token
// default; a larger Builder-configured allowance still wins.
func TestPromptTemplateOverheadFromSpec(t *testing.T) {
	qwen38 := &BillingTemplateSpecV1{PromptOverheadTokens: 160}
	for _, c := range []struct {
		name       string
		configured uint64
		spec       *BillingTemplateSpecV1
		want       uint64
	}{
		{"no_spec_default", 0, nil, DefaultPromptTemplateOverheadTokens},
		{"no_spec_configured", 64, nil, 64},
		{"spec_replaces_default", 0, qwen38, 160},
		{"spec_replaces_configured_64", 64, qwen38, 160},
		{"larger_configured_wins", 200, qwen38, 200},
		{"spec_unset", 64, &BillingTemplateSpecV1{}, 64},
	} {
		if got := EffectivePromptTemplateOverheadTokens(c.configured, c.spec); got != c.want {
			t.Fatalf("%s: overhead %d, want %d", c.name, got, c.want)
		}
	}

	// TOKSPEC: Qwen3.8 with one minimal tool needs 136 tokens over the payload bytes. With the
	// profile's 160 the honest count verifies; with the bare default it would exceed the bound.
	in := PromptTokensUpperBoundInput{
		ReportedPromptTokens: 300 + 136, HasCanonicalPromptBytes: true, CanonicalPromptBytes: 300,
		TemplateOverheadTokens: 64, HasTemplateSpec: true, Spec: qwen38,
	}
	if r := CheckPromptTokensUpperBoundWithOptions(in); !r.Verified || r.UpperBound != 300+160 {
		t.Fatalf("spec overhead 160: %+v", r)
	}
	in.Spec = &BillingTemplateSpecV1{}
	if r := CheckPromptTokensUpperBoundWithOptions(in); r.AnomalyClass != BillingAnomalySuspectedMismatch || r.UpperBound != 300+64 {
		t.Fatalf("default overhead 64, no tools: %+v", r)
	}
}

// Round 4 (TOKSPEC 1), as revised in round 5: over the byte bound, a request with tool definitions
// or tool-call history is checked against the tool hard bound and verifies within it (the template's
// tool rendering is not covered by the byte bound); without tools it is still suspected. Within the
// byte bound tools change nothing.
func TestPromptOverBoundWithToolsVerifiesWithinHardBound(t *testing.T) {
	base := PromptTokensUpperBoundInput{
		HasCanonicalPromptBytes: true, CanonicalPromptBytes: 200, TemplateOverheadTokens: 64, HasTemplateSpec: true,
	}
	over := base
	over.ReportedPromptTokens = 200 + 64 + 126
	over.ToolsPresent = true
	over.ToolJSONBytes = 150 // round 5: within upper + tool JSON bytes
	r := CheckPromptTokensUpperBoundWithOptions(over)
	if !r.Verified || r.VerifiedPromptTokens != 200+64+126 || r.Status != BillingCheckStatusVerified || r.AnomalyClass != BillingAnomalyUnspecified || r.Reason != "" {
		t.Fatalf("over bound with tools: %+v", r)
	}
	over.ToolsPresent = false
	if r := CheckPromptTokensUpperBoundWithOptions(over); r.AnomalyClass != BillingAnomalySuspectedMismatch || r.Reason != "prompt_tokens_exceeds_byte_upper_bound" {
		t.Fatalf("over bound without tools: %+v", r)
	}
	within := base
	within.ReportedPromptTokens = 250
	within.ToolsPresent = true
	if r := CheckPromptTokensUpperBoundWithOptions(within); !r.Verified || r.VerifiedPromptTokens != 250 {
		t.Fatalf("within bound with tools: %+v", r)
	}
}

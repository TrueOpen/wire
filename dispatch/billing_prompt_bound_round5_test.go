package dispatch

import "testing"

// D5 round 5 (new 4, second revision): a request with tools verifies its input side up to the tool
// hard bound (upper bound + the tool JSON's byte length + a 256-token tool preamble); above it the
// report is SUSPECTED_MISMATCH. Without tools the byte bound alone applies, as before. The bounds
// below are written out by hand: payload 300 bytes, template allowance 64, tool JSON 92 bytes ->
// upper 364, hard 364 + 92 + 256 = 712.
func TestPromptToolHardBound(t *testing.T) {
	in := PromptTokensUpperBoundInput{
		HasCanonicalPromptBytes: true, CanonicalPromptBytes: 300, TemplateOverheadTokens: 64,
		HasTemplateSpec: true, ToolsPresent: true, ToolJSONBytes: 92,
	}
	for _, c := range []struct {
		reported uint64
		class    uint32
		reason   string
		verified bool
	}{
		{364, BillingAnomalyUnspecified, "", true},                                   // at the upper bound
		{365, BillingAnomalyUnspecified, "", true},                                   // just over it
		{712, BillingAnomalyUnspecified, "", true},                                   // at the hard bound
		{713, BillingAnomalySuspectedMismatch, PromptOverToolHardBoundReason, false}, // just over it
		{1_000_000, BillingAnomalySuspectedMismatch, PromptOverToolHardBoundReason, false},
	} {
		in.ReportedPromptTokens = c.reported
		r := CheckPromptTokensUpperBoundWithOptions(in)
		if r.Verified != c.verified || r.AnomalyClass != c.class || r.Reason != c.reason || r.UpperBound != 364 {
			t.Fatalf("reported %d: %+v", c.reported, r)
		}
		if c.verified && (r.Status != BillingCheckStatusVerified || r.VerifiedPromptTokens != c.reported) {
			t.Fatalf("reported %d: status %d verified %d", c.reported, r.Status, r.VerifiedPromptTokens)
		}
		if !c.verified && (r.Status != BillingCheckStatusPending || r.ToolHardBound != 712) {
			t.Fatalf("reported %d: status %d hard %d", c.reported, r.Status, r.ToolHardBound)
		}
		if c.reported > 364 && r.ToolHardBound != 712 {
			t.Fatalf("reported %d: hard bound %d, want 712", c.reported, r.ToolHardBound)
		}
	}

	if ToolHardBoundPreambleTokens != 256 {
		t.Fatalf("tool preamble allowance %d", ToolHardBoundPreambleTokens)
	}

	// A profile allowance raises both bounds: Qwen3.8's 160 -> upper 460, hard 808.
	in.Spec = &BillingTemplateSpecV1{PromptOverheadTokens: 160}
	in.ReportedPromptTokens = 808
	if r := CheckPromptTokensUpperBoundWithOptions(in); !r.Verified || r.Status != BillingCheckStatusVerified || r.ToolHardBound != 808 {
		t.Fatalf("profile allowance, at hard bound: %+v", r)
	}
	in.ReportedPromptTokens = 809
	if r := CheckPromptTokensUpperBoundWithOptions(in); r.AnomalyClass != BillingAnomalySuspectedMismatch || r.Reason != PromptOverToolHardBoundReason {
		t.Fatalf("profile allowance, over hard bound: %+v", r)
	}

	// Without tools the tool JSON byte count is ignored, as before: at the upper bound verified, one
	// over it suspected.
	in.Spec = nil
	in.ToolsPresent = false
	in.ReportedPromptTokens = 364
	if r := CheckPromptTokensUpperBoundWithOptions(in); !r.Verified || r.ToolHardBound != 0 {
		t.Fatalf("no tools, at the upper bound: %+v", r)
	}
	in.ReportedPromptTokens = 365
	if r := CheckPromptTokensUpperBoundWithOptions(in); r.Verified || r.AnomalyClass != BillingAnomalySuspectedMismatch || r.Reason != "prompt_tokens_exceeds_byte_upper_bound" {
		t.Fatalf("no tools: %+v", r)
	}

	// Measured honest case (Qwen3.8-27B chat template, one parameterless tool, user "hi"): 99 input
	// bytes, 45 tool JSON bytes, 266 prompt tokens. Over upper + tool bytes with the 64 default
	// (99+64+45 = 208), within the hard bound (464): verified, never an accusation.
	honest := PromptTokensUpperBoundInput{HasCanonicalPromptBytes: true, CanonicalPromptBytes: 99, TemplateOverheadTokens: 64,
		HasTemplateSpec: true, ToolsPresent: true, ToolJSONBytes: 45, ReportedPromptTokens: 266}
	if r := CheckPromptTokensUpperBoundWithOptions(honest); !r.Verified || r.VerifiedPromptTokens != 266 || r.ToolHardBound != 464 {
		t.Fatalf("honest parameterless tool: %+v", r)
	}

	// A saturating tool byte count never wraps the hard bound.
	in.ToolsPresent = true
	in.ToolJSONBytes = ^uint64(0)
	in.ReportedPromptTokens = ^uint64(0)
	if r := CheckPromptTokensUpperBoundWithOptions(in); !r.Verified || r.ToolHardBound != ^uint64(0) {
		t.Fatalf("saturating: %+v", r)
	}
}

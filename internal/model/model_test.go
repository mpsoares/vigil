package model

import (
	"testing"
	"time"
)

func TestComputeExitCode(t *testing.T) {
	cases := []struct {
		assessment AssessmentStatus
		policy     PolicyStatus
		want       int
	}{
		{AssessmentComplete, PolicyPass, ExitOK},
		{AssessmentComplete, PolicyFail, ExitPolicyFailure},
		{AssessmentComplete, PolicyNotEvaluated, ExitOperationalError},
		{AssessmentPartial, PolicyPass, ExitOperationalError},
		{AssessmentPartial, PolicyFail, ExitOperationalError},
		{AssessmentFailed, PolicyPass, ExitOperationalError},
		{AssessmentFailed, PolicyNotEvaluated, ExitOperationalError},
	}
	for _, tc := range cases {
		if got := ComputeExitCode(tc.assessment, tc.policy); got != tc.want {
			t.Errorf("ComputeExitCode(%s, %s) = %d, want %d", tc.assessment, tc.policy, got, tc.want)
		}
	}
}

func TestSeverityRankAndHelpers(t *testing.T) {
	if !(SeverityRank(SeverityCritical) > SeverityRank(SeverityHigh) &&
		SeverityRank(SeverityHigh) > SeverityRank(SeverityMedium) &&
		SeverityRank(SeverityMedium) > SeverityRank(SeverityLow) &&
		SeverityRank(SeverityLow) > SeverityRank(SeverityUnknown)) {
		t.Fatalf("unexpected severity rank ordering")
	}

	ts := NewUTCString(time.Date(2026, 5, 1, 10, 20, 30, 0, time.FixedZone("UTC+2", 7200)))
	if ts != "2026-05-01T08:20:30Z" {
		t.Errorf("NewUTCString = %q, want 2026-05-01T08:20:30Z", ts)
	}
	if b := BoolPtr(true); b == nil || !*b {
		t.Errorf("BoolPtr(true) failed")
	}
}

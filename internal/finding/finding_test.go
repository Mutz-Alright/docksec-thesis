package finding

import "testing"

func TestFindingOccurrenceIdentity(t *testing.T) {
	target := Target{Type: TargetDockerfile, Name: "Dockerfile"}
	location := &Location{Path: "Dockerfile", Line: 4}
	first := New("CIS-4.10", "Potential secret", SeverityHigh, target).
		WithLocation(location).
		WithOccurrenceIdentity("pattern_match", "github_token", 10, 50)
	second := New("CIS-4.10", "Potential secret", SeverityHigh, target).
		WithLocation(location).
		WithOccurrenceIdentity("pattern_match", "github_token", 51, 91)
	changedValueSameOccurrence := New("CIS-4.10", "Potential secret", SeverityHigh, target).
		WithLocation(location).
		WithOccurrenceIdentity("pattern_match", "github_token", 10, 50)

	if first.ID == second.ID {
		t.Fatal("different occurrence spans must have different IDs")
	}
	if first.ID != changedValueSameOccurrence.ID {
		t.Fatal("occurrence ID must not depend on matched secret value")
	}
}

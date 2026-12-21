package analyzer

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/CarterPerez-dev/docksec/internal/finding"
	"github.com/docker/docker/api/types/system"
)

type daemonInfoStub struct {
	info  system.Info
	err   error
	calls int
}

func (s *daemonInfoStub) Info(context.Context) (system.Info, error) {
	s.calls++
	return s.info, s.err
}

func cveFindings(t *testing.T, findings finding.Collection) map[string]*finding.Finding {
	t.Helper()
	out := make(map[string]*finding.Finding)
	for _, f := range findings {
		if f.RuleID == "CVE-2024-41110" || f.RuleID == "CVE-2026-34040" {
			out[f.RuleID] = f
		}
	}
	return out
}

func TestDaemonAnalyzerAuthZGate(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version string
		authz   []string
		want24  bool
		want26  bool
	}{
		{name: "nil suppresses both", version: "27.1.0"},
		{name: "empty suppresses both", version: "27.1.0", authz: []string{}},
		{name: "reported runs both matchers", version: "27.1.0", authz: []string{"authz"}, want24: true, want26: true},
		{name: "legacy version matches only CVE-2024-41110", version: "19.03.15", authz: []string{"authz"}, want24: true},
		{name: "strict version matches only CVE-2026-34040", version: "28.0.0", authz: []string{"authz"}, want26: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := NewDaemonAnalyzer(&daemonInfoStub{info: system.Info{ServerVersion: tc.version, Plugins: system.PluginsInfo{Authorization: tc.authz}}})
			got, err := a.Analyze(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			findings := cveFindings(t, got)
			if _, ok := findings["CVE-2024-41110"]; ok != tc.want24 {
				t.Errorf("CVE-2024-41110 present = %t, want %t", ok, tc.want24)
			}
			if _, ok := findings["CVE-2026-34040"]; ok != tc.want26 {
				t.Errorf("CVE-2026-34040 present = %t, want %t", ok, tc.want26)
			}
			if len(tc.authz) > 0 {
				assertDaemonCISFindings(t, got)
			}
		})
	}
}

func assertDaemonCISFindings(t *testing.T, findings finding.Collection) {
	t.Helper()
	got := map[string]bool{}
	for _, f := range findings {
		got[f.RuleID] = true
	}
	for _, ruleID := range []string{"CIS-2.7", "CIS-2.14", "CIS-2.8", "CIS-2.3", "DS-CGROUP-001"} {
		if !got[ruleID] {
			t.Errorf("AuthZ gate removed existing daemon finding %s", ruleID)
		}
	}
}

func TestCVE2024PatchCeilings(t *testing.T) {
	for _, tc := range []struct {
		version string
		want    bool
	}{
		{"20.10.27", true}, {"20.10.28", false},
		{"23.0.14", true}, {"23.0.15", false},
		{"25.0.5", true}, {"25.0.6", false},
		{"26.0.2", true}, {"26.0.3", false},
		{"26.1.4", true}, {"26.1.5", false},
		{"27.0.3", true}, {"27.0.4", false},
		{"27.1.0", true}, {"27.1.1", false},
		{"20.10.0", true}, {"27.2.0", false}, {"v27.1.0", true},
		{"24.0.9", false}, {"24.0.99", false}, {"24.1.0", false},
	} {
		if got := matchesCVE2024(tc.version); got != tc.want {
			t.Errorf("matchesCVE2024(%q) = %t, want %t", tc.version, got, tc.want)
		}
	}
}

func TestCVE2024Historical1903Exception(t *testing.T) {
	for _, tc := range []struct {
		version string
		want    bool
	}{
		{"19.03.15", true}, {"v19.03.15", true}, {"19.03.16", false}, {"19.3.15", false}, {"19.03.bad", false}, {"not-a-version", false},
	} {
		if got := matchesCVE2024(tc.version); got != tc.want {
			t.Errorf("matchesCVE2024(%q) = %t, want %t", tc.version, got, tc.want)
		}
	}
	if _, ok := parseEngineVersion("19.03.15"); ok {
		t.Fatal("strict parser accepted the historical 19.03 format")
	}
	if _, ok := parseEngineVersion("19.3.15"); !ok {
		t.Fatal("strict parser rejected valid SemVer 19.3.15")
	}
}

func TestLegacy1903RunsBothIndependentMatchers(t *testing.T) {
	for _, tc := range []struct {
		version string
		want24  bool
		want26  bool
	}{
		{"19.03.15", true, false},
		{"v19.03.15", true, false},
		{"19.03.16", false, false},
		{"19.3.15", false, true},
		{"19.03.malformed", false, false},
		{"malformed", false, false},
	} {
		got := cveFindings(t, checkAuthZCVEs(finding.Target{Type: finding.TargetDaemon}, tc.version))
		if _, ok := got["CVE-2024-41110"]; ok != tc.want24 {
			t.Errorf("CVE-2024-41110 match for %q = %t, want %t", tc.version, ok, tc.want24)
		}
		if _, ok := got["CVE-2026-34040"]; ok != tc.want26 {
			t.Errorf("CVE-2026-34040 match for %q = %t, want %t", tc.version, ok, tc.want26)
		}
	}
}

func TestCVE2026BoundaryAndSemVer(t *testing.T) {
	for _, tc := range []struct {
		version string
		want    bool
	}{
		{"29.3.0", true}, {"29.3.1", false}, {"29.3.2", false},
		{"28.0.0", true}, {"22.0.0", true}, {"19.03.15", false},
		{"v29.3.1-rc.1", true}, {"29.3.1+build.4", false}, {"29.3", false}, {"29.03.1", false}, {"unknown", false},
	} {
		findings := checkAuthZCVEs(finding.Target{Type: finding.TargetDaemon}, tc.version)
		_, got := cveFindings(t, findings)["CVE-2026-34040"]
		if got != tc.want {
			t.Errorf("CVE-2026-34040 match for %q = %t, want %t", tc.version, got, tc.want)
		}
	}
}

func TestCVEFindingsAreIndependent(t *testing.T) {
	findings := cveFindings(t, checkAuthZCVEs(finding.Target{Type: finding.TargetDaemon}, "27.1.0"))
	if len(findings) != 2 {
		t.Fatalf("got %d CVE findings, want both independent matches", len(findings))
	}
	if findings["CVE-2024-41110"].Severity != finding.SeverityCritical || findings["CVE-2026-34040"].Severity != finding.SeverityHigh {
		t.Fatal("CVE severities do not match the design")
	}
	if findings["CVE-2024-41110"].Category != string(CategoryDaemon) || findings["CVE-2026-34040"].Category != string(CategoryDaemon) {
		t.Fatal("CVE findings must use the daemon category")
	}
	findings = cveFindings(t, checkAuthZCVEs(finding.Target{Type: finding.TargetDaemon}, "29.0.0"))
	if len(findings) != 1 || findings["CVE-2026-34040"] == nil {
		t.Fatal("CVE-2026-34040 must match independently when CVE-2024-41110 does not")
	}
	findings = cveFindings(t, checkAuthZCVEs(finding.Target{Type: finding.TargetDaemon}, "19.03.15"))
	if len(findings) != 1 || findings["CVE-2024-41110"] == nil {
		t.Fatal("CVE-2024-41110 legacy match must not create a CVE-2026-34040 finding")
	}
	assertPotentialCVE(t, findings["CVE-2024-41110"], finding.SeverityCritical,
		"https://github.com/moby/moby/security/advisories/GHSA-v23v-6jw2-98fq",
		"Upgrade Docker Engine to the latest patched release for this release line or vendor; restrict Docker Engine API access until upgraded.")
	if !strings.Contains(findings["CVE-2024-41110"].Description, "historical 19.03 version format") {
		t.Fatal("legacy CVE-2024-41110 description must identify the 19.03 format")
	}
	both := cveFindings(t, checkAuthZCVEs(finding.Target{Type: finding.TargetDaemon}, "27.1.0"))
	assertPotentialCVE(t, both["CVE-2024-41110"], finding.SeverityCritical,
		"https://github.com/moby/moby/security/advisories/GHSA-v23v-6jw2-98fq",
		"Upgrade Docker Engine to the latest patched release for this release line or vendor; restrict Docker Engine API access until upgraded.")
	if strings.Contains(both["CVE-2024-41110"].Description, "historical 19.03 version format") {
		t.Fatal("strict SemVer CVE-2024-41110 description must not use the legacy 19.03 wording")
	}
	assertPotentialCVE(t, both["CVE-2026-34040"], finding.SeverityHigh,
		"https://github.com/advisories/GHSA-x744-4wpc-v9h2",
		"Upgrade Docker Engine to 29.3.1 or later. If upgrading is not currently possible, restrict access to the Docker Engine API and avoid using body-inspecting Authorization Plugins.")
}

func assertPotentialCVE(t *testing.T, f *finding.Finding, severity finding.Severity, reference, remediation string) {
	t.Helper()
	if f == nil {
		t.Fatal("missing CVE finding")
	}
	if f.Severity != severity {
		t.Errorf("severity = %s, want %s", f.Severity, severity)
	}
	if f.Category != string(CategoryDaemon) {
		t.Errorf("category = %q, want %q", f.Category, CategoryDaemon)
	}
	if f.CISControl != nil {
		t.Errorf("CIS control = %#v, want none", f.CISControl)
	}
	if f.Remediation != remediation {
		t.Errorf("remediation = %q, want %q", f.Remediation, remediation)
	}
	if len(f.References) != 1 || f.References[0] != reference {
		t.Errorf("references = %#v, want [%s]", f.References, reference)
	}
	for _, phrase := range []string{
		"does not prove that the plugin inspects request or response bodies",
		"may be unaffected",
		"potential exposure only",
		"exploitation is not confirmed",
	} {
		if !strings.Contains(f.Description, phrase) {
			t.Errorf("description %q missing %q", f.Description, phrase)
		}
	}
}

func TestDaemonAnalyzerInfoErrorAndSingleCall(t *testing.T) {
	infoErr := errors.New("daemon info unavailable")
	client := &daemonInfoStub{
		info: system.Info{ServerVersion: "27.1.0", Plugins: system.PluginsInfo{Authorization: []string{"authz"}}},
		err:  infoErr,
	}
	findings, err := NewDaemonAnalyzer(client).Analyze(context.Background())
	if err != infoErr || findings != nil {
		t.Fatalf("Analyze() = (%v, %v), want (nil, original Info error)", findings, err)
	}
	if client.calls != 1 {
		t.Fatalf("Info called %d times, want once", client.calls)
	}

	client.err = nil
	findings, err = NewDaemonAnalyzer(client).Analyze(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if client.calls != 2 {
		t.Fatalf("two analyses made %d Info calls total, want two", client.calls)
	}
	if len(cveFindings(t, findings)) != 2 {
		t.Fatal("reported AuthZ and supported version should produce both CVE findings")
	}
}

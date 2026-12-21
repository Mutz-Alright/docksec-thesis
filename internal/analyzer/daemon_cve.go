package analyzer

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/CarterPerez-dev/docksec/internal/finding"
)

var engineVersionPattern = regexp.MustCompile(`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-((?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$`)
var numericIdentifier = regexp.MustCompile(`^[0-9]+$`)
var legacy1903VersionPattern = regexp.MustCompile(`^v?19\.03\.(0|[1-9][0-9]*)(?:-((?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$`)

type engineVersion struct {
	major, minor, patch string
	prerelease          []string
	hasPrerelease       bool
}

func parseEngineVersion(s string) (engineVersion, bool) {
	m := engineVersionPattern.FindStringSubmatch(s)
	if m == nil {
		return engineVersion{}, false
	}
	return engineVersion{major: m[1], minor: m[2], patch: m[3], prerelease: splitIdentifiers(m[4]), hasPrerelease: m[4] != ""}, true
}

func parseLegacy1903Version(s string) (engineVersion, bool) {
	m := legacy1903VersionPattern.FindStringSubmatch(s)
	if m == nil {
		return engineVersion{}, false
	}
	return engineVersion{major: "19", minor: "03", patch: m[1], prerelease: splitIdentifiers(m[2]), hasPrerelease: m[2] != ""}, true
}

func splitIdentifiers(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ".")
}

func compareNumericVersion(a, b string) int {
	if len(a) < len(b) {
		return -1
	}
	if len(a) > len(b) {
		return 1
	}
	return strings.Compare(a, b)
}

func compareEngineVersion(a, b engineVersion) int {
	for _, parts := range [][2]string{{a.major, b.major}, {a.minor, b.minor}, {a.patch, b.patch}} {
		if c := compareNumericVersion(parts[0], parts[1]); c != 0 {
			return c
		}
	}
	if !a.hasPrerelease && !b.hasPrerelease {
		return 0
	}
	if !a.hasPrerelease {
		return 1
	}
	if !b.hasPrerelease {
		return -1
	}
	for i := 0; i < len(a.prerelease) && i < len(b.prerelease); i++ {
		x, y := a.prerelease[i], b.prerelease[i]
		xNumeric, yNumeric := numericIdentifier.MatchString(x), numericIdentifier.MatchString(y)
		if xNumeric && yNumeric {
			if c := compareNumericVersion(x, y); c != 0 {
				return c
			}
		} else if xNumeric != yNumeric {
			if xNumeric {
				return -1
			}
			return 1
		} else if c := strings.Compare(x, y); c != 0 {
			return c
		}
	}
	if len(a.prerelease) < len(b.prerelease) {
		return -1
	}
	if len(a.prerelease) > len(b.prerelease) {
		return 1
	}
	return 0
}

func matchesCVE2024(version string) bool {
	v, ok := parseEngineVersion(version)
	if !ok {
		// Docker's historical 19.03 branch used a zero-padded minor component.
		v, ok = parseLegacy1903Version(version)
		if !ok {
			return false
		}
		return compareNumericVersion(v.patch, "15") <= 0
	}
	// 24.0.x is omitted because advisories conflict; omission does not mean safe.
	ceilings := map[string]string{
		"20.10": "27",
		"23.0":  "14",
		"25.0":  "5",
		"26.0":  "2",
		"26.1":  "4",
		"27.0":  "3",
		"27.1":  "0",
	}
	ceiling, ok := ceilings[v.major+"."+v.minor]
	return ok && compareEngineVersion(v, engineVersion{major: v.major, minor: v.minor, patch: ceiling}) <= 0
}

var cve2026FixedVersion, _ = parseEngineVersion("29.3.1")

const authzBodyLimitation = "Engine Info lists an authorization plugin name but does not prove that the plugin inspects request or response bodies; a plugin that does not inspect those bodies may be unaffected."

func checkAuthZCVEs(target finding.Target, version string) finding.Collection {
	var findings finding.Collection
	v, strict := parseEngineVersion(version)
	// 19.03.<patch> is not SemVer. Only the CVE-2024-41110 legacy matcher accepts it.
	if matchesCVE2024(version) {
		findings = append(findings, newCVE2024Finding(target, version, !strict))
	}
	if strict && compareEngineVersion(v, cve2026FixedVersion) < 0 {
		findings = append(findings, newCVE2026Finding(target, version))
	}
	return findings
}

func newCVE2024Finding(target finding.Target, version string, legacy bool) *finding.Finding {
	versionCondition := fmt.Sprintf("Docker Engine %s is within an upstream affected release line", version)
	if legacy {
		versionCondition = fmt.Sprintf("Docker Engine %s uses the historical 19.03 version format and is within the upstream affected ceiling", version)
	}
	description := fmt.Sprintf("%s and Docker Info reports at least one authorization plugin. %s These conditions indicate potential exposure only; exploitation is not confirmed. Engine Info does not identify Docker EE, Mirantis Container Runtime, or vendor backports, which may be excluded or patched.", versionCondition, authzBodyLimitation)
	return finding.New("CVE-2024-41110", "Docker Engine may be affected by CVE-2024-41110", finding.SeverityCritical, target).
		WithDescription(description).
		WithCategory(string(CategoryDaemon)).
		WithRemediation("Upgrade Docker Engine to the latest patched release for this release line or vendor; restrict Docker Engine API access until upgraded.").
		WithReferences("https://github.com/moby/moby/security/advisories/GHSA-v23v-6jw2-98fq")
}

func newCVE2026Finding(target finding.Target, version string) *finding.Finding {
	description := fmt.Sprintf("Docker Engine %s is below the upstream affected-version threshold 29.3.1 and Docker Info reports at least one authorization plugin. %s These conditions indicate potential exposure only; exploitation is not confirmed. Engine Info does not identify vendor backports.", version, authzBodyLimitation)
	return finding.New("CVE-2026-34040", "Docker Engine may be affected by CVE-2026-34040", finding.SeverityHigh, target).
		WithDescription(description).
		WithCategory(string(CategoryDaemon)).
		WithRemediation("Upgrade Docker Engine to 29.3.1 or later. If upgrading is not currently possible, restrict access to the Docker Engine API and avoid using body-inspecting Authorization Plugins.").
		WithReferences("https://github.com/advisories/GHSA-x744-4wpc-v9h2")
}

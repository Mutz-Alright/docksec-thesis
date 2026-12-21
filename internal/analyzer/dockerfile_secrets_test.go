package analyzer

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/moby/buildkit/frontend/dockerfile/parser"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/docksec/internal/finding"
	"github.com/CarterPerez-dev/docksec/internal/report"
	"github.com/CarterPerez-dev/docksec/internal/rules"
)

const githubCanary = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcd"

func analyzeDockerfileText(t *testing.T, input string) finding.Collection {
	t.Helper()
	path := filepath.Join(t.TempDir(), "Dockerfile")
	require.NoError(t, os.WriteFile(path, []byte(input), 0o600))
	findings, err := NewDockerfileAnalyzer(path).Analyze(context.Background())
	require.NoError(t, err)
	return findings
}

func TestSecretOccurrenceSpanUsesDeclaredGroup(t *testing.T) {
	tests := []struct {
		detector string
		line     string
		want     string
	}{
		{"Stripe API Key", "sk_test_0123456789abcdefghijklmn", "sk_test_0123456789abcdefghijklmn"},
		{"SSH Private Key", "-----BEGIN RSA PRIVATE KEY-----", "-----BEGIN RSA PRIVATE KEY-----"},
		{"Database Connection URL with credentials", "postgres://user:synthetic-pass@db/app", "postgres://user:synthetic-pass@db/app"},
		{"Connection String with password", "Server=db;Password=synthetic-pass", "Server=db;Password=synthetic-pass"},
	}
	for _, tt := range tests {
		t.Run(tt.detector, func(t *testing.T) {
			var detector *rules.SecretPattern
			for i := range rules.SecretPatterns {
				if rules.SecretPatterns[i].Description == tt.detector {
					detector = &rules.SecretPatterns[i]
					break
				}
			}
			require.NotNil(t, detector)
			matches := detector.Pattern.FindStringSubmatchIndex(tt.line)
			require.NotNil(t, matches)
			span, err := secretOccurrenceSpan(matches, detector.SpanGroup, detector.Pattern.NumSubexp())
			require.NoError(t, err)
			require.Equal(t, tt.want, tt.line[span[0]:span[1]])
		})
	}
}

func TestSecretOccurrenceSpanRejectsInvalidCapture(t *testing.T) {
	t.Run("capture group exceeds regex groups", func(t *testing.T) {
		pattern := regexp.MustCompile(`(token)`)
		matches := pattern.FindStringSubmatchIndex("token")
		_, err := secretOccurrenceSpan(matches, 2, pattern.NumSubexp())
		require.Error(t, err)
	})

	t.Run("capture group did not participate", func(t *testing.T) {
		pattern := regexp.MustCompile(`(optional)?token`)
		matches := pattern.FindStringSubmatchIndex("token")
		_, err := secretOccurrenceSpan(matches, 1, pattern.NumSubexp())
		require.Error(t, err)
	})

	t.Run("zero selects full match", func(t *testing.T) {
		pattern := regexp.MustCompile(`(prefix)(token)`)
		matches := pattern.FindStringSubmatchIndex("prefixtoken")
		span, err := secretOccurrenceSpan(matches, 0, pattern.NumSubexp())
		require.NoError(t, err)
		require.Equal(t, "prefixtoken", "prefixtoken"[span[0]:span[1]])
	})
}

func TestSensitiveNameEvidenceOnlyMatchesItsValue(t *testing.T) {
	findings := cis410(analyzeDockerfileText(t,
		"FROM scratch\nENV API_KEY=ordinary OTHER_TOKEN="+githubCanary+"\n"))
	require.Len(t, findings, 2)

	var nameOnly *finding.Finding
	var tokenFinding *finding.Finding
	for _, item := range findings {
		if item.Title == "Sensitive variable in ENV: API_KEY" {
			nameOnly = item
		}
		if item.Title == "Potential github_token detected in Dockerfile" {
			tokenFinding = item
		}
	}
	require.NotNil(t, nameOnly)
	require.NotNil(t, tokenFinding)
	nameEvidence := false
	for _, evidence := range nameOnly.Evidence {
		nameEvidence = nameEvidence || evidence.Kind == "sensitive_name"
	}
	require.True(t, nameEvidence)
	patternEvidence := false
	sensitiveEvidence := false
	for _, evidence := range tokenFinding.Evidence {
		patternEvidence = patternEvidence || evidence.Kind == "pattern_match"
		sensitiveEvidence = sensitiveEvidence || evidence.Kind == "sensitive_name"
	}
	require.True(t, patternEvidence)
	require.False(t, sensitiveEvidence)
	require.NotEqual(t, nameOnly.ID, tokenFinding.ID)
}

func TestSensitiveNameMissingFromLogicalLineHasNoSpan(t *testing.T) {
	nameStart, valueStart, valueEnd := dockerfileVariableSpans(
		"ENV OTHER=ordinary", "ENV", "API_KEY=unmatched", "API_KEY",
	)
	require.Equal(t, -1, nameStart)
	require.Equal(t, -1, valueStart)
	require.Equal(t, -1, valueEnd)

	nameStart, valueStart, valueEnd = dockerfileVariableSpans(
		"ENV OTHER=API_KEY=actual API_KEY=actual", "ENV", "API_KEY=actual", "API_KEY",
	)
	require.Equal(t, -1, nameStart)
	require.Equal(t, -1, valueStart)
	require.Equal(t, -1, valueEnd)
}

func TestSensitiveARGNameWithoutDefaultHasSpan(t *testing.T) {
	findings := cis410(analyzeDockerfileText(t, "FROM scratch\nARG API_TOKEN\n"))
	require.Len(t, findings, 1)
	require.Equal(t, "Sensitive variable in ARG: API_TOKEN", findings[0].Title)
	require.True(t, findings[0].HasOccurrenceIdentity())
	require.Equal(t, []finding.Evidence{{
		Kind:         "sensitive_name",
		LogicalStart: len("ARG "),
		LogicalEnd:   len("ARG API_TOKEN"),
		VariableName: "API_TOKEN",
	}}, findings[0].Evidence)
}

func TestDockerfileVariableSpansKeepEscapedQuoteInValue(t *testing.T) {
	line := `ARG API_TOKEN="first\"second"`
	token := `API_TOKEN=first"second`
	nameStart, valueStart, valueEnd := dockerfileVariableSpans(line, "ARG", token, "API_TOKEN")
	require.Equal(t, len("ARG "), nameStart)
	require.Equal(t, strings.Index(line, `"first`)+1, valueStart)
	require.Equal(t, strings.LastIndex(line, `"`), valueEnd)
	require.Equal(t, `first\"second`, line[valueStart:valueEnd])
}

func cis410(findings finding.Collection) finding.Collection {
	var result finding.Collection
	for _, item := range findings {
		if item.RuleID == "CIS-4.10" {
			result = append(result, item)
		}
	}
	return result
}

func TestDockerfileAnalyzer_CheckSecretsOccurrences(t *testing.T) {
	tests := []struct {
		name             string
		input            string
		wantFindings     int
		wantPatternTypes []string
		wantSensitive    bool
		wantEntropy      bool
	}{
		{
			name:             "T1 one token recognized by two detectors",
			input:            "FROM scratch\nENV GITHUB_TOKEN=" + githubCanary + "\n",
			wantFindings:     1,
			wantPatternTypes: []string{"github_token"},
			wantSensitive:    true,
			wantEntropy:      true,
		},
		{
			name:             "T2 different secret types on one line",
			input:            "FROM scratch\nRUN printf '%s' '" + githubCanary + " glpat-abcdefghijklmnopqrstuvwx'\n",
			wantFindings:     2,
			wantPatternTypes: []string{"github_token", "gitlab_token"},
		},
		{
			name:             "T3 two same-type occurrences on one line",
			input:            "FROM scratch\nRUN printf '%s' '" + githubCanary + " ghp_0123456789abcdefghijklmnopqrstuvwxyz'\n",
			wantFindings:     2,
			wantPatternTypes: []string{"github_token", "github_token"},
		},
		{
			name:          "T4 sensitive name with ordinary value",
			input:         "FROM scratch\nENV API_KEY=abc\n",
			wantFindings:  1,
			wantSensitive: true,
		},
		{
			name:             "T5 ordinary name with pattern secret",
			input:            "FROM scratch\nENV CACHE_VALUE=" + githubCanary + "\n",
			wantFindings:     1,
			wantPatternTypes: []string{"github_token"},
			wantEntropy:      true,
		},
		{
			name:          "T6 name heuristic false positive is not confirmed credential",
			input:         "FROM scratch\nENV SECRET_MODE=development\n",
			wantFindings:  1,
			wantSensitive: true,
		},
		{
			name:             "T7 regex-shaped value remains a candidate",
			input:            "FROM scratch\nRUN echo '" + githubCanary + "'\n",
			wantFindings:     1,
			wantPatternTypes: []string{"github_token"},
		},
		{
			name:             "T8 multiline RUN uses logical offsets",
			input:            "FROM scratch\nRUN printf '%s' 'ordinary' \\\n    && printf '%s' '" + githubCanary + "'\n",
			wantFindings:     1,
			wantPatternTypes: []string{"github_token"},
		},
		{
			name:             "T9 backtick continuation",
			input:            "# escape=`\nFROM scratch\nRUN echo `\n    '" + githubCanary + "'\n",
			wantFindings:     1,
			wantPatternTypes: []string{"github_token"},
		},
		{
			name:             "T10 key-value and value detector merge provenance",
			input:            "FROM scratch\nENV DD_API_KEY=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
			wantFindings:     1,
			wantPatternTypes: []string{"api_key"},
			wantSensitive:    true,
		},
		{
			name:         "T11 no matching secret stays empty",
			input:        "FROM scratch\nENV CACHE_VALUE=short\n",
			wantFindings: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			all := analyzeDockerfileText(t, tt.input)
			got := cis410(all)
			require.Len(t, got, tt.wantFindings)
			if tt.wantEntropy {
				hasEntropy := false
				for _, item := range all {
					hasEntropy = hasEntropy || item.RuleID == "DS-HIGH-ENTROPY"
				}
				require.True(t, hasEntropy)
			}
			for _, item := range got {
				require.NotContains(t, fmt.Sprintf("%#v", item), githubCanary)
			}

			var gotTypes []string
			for _, item := range got {
				itemPatternType := ""
				patternDetectors := 0
				for _, evidence := range item.Evidence {
					if evidence.Kind == "pattern_match" {
						itemPatternType = evidence.SecretType
						patternDetectors++
					}
					if evidence.Kind == "sensitive_name" {
						require.NotContains(t, item.Title, "confirmed")
					}
				}
				if itemPatternType != "" {
					gotTypes = append(gotTypes, itemPatternType)
				}
				if tt.name == "T1 one token recognized by two detectors" || tt.name == "T10 key-value and value detector merge provenance" {
					require.Equal(t, 2, patternDetectors)
					var spans [][2]int
					for _, evidence := range item.Evidence {
						if evidence.Kind == "pattern_match" {
							spans = append(spans, [2]int{evidence.LogicalStart, evidence.LogicalEnd})
						}
					}
					require.Equal(t, spans[0], spans[1])
				}
				if item.Title == "Sensitive variable in ENV: API_KEY" || item.Title == "Sensitive variable in ENV: SECRET_MODE" {
					require.Contains(t, item.Description, "not confirmed as a credential")
				}
				if tt.wantPatternTypes != nil {
					for _, evidence := range item.Evidence {
						if evidence.Kind == "pattern_match" {
							require.Greater(t, evidence.LogicalEnd, evidence.LogicalStart)
							require.NotContains(t, item.Title, githubCanary)
						}
					}
				}
			}
			require.Equal(t, tt.wantPatternTypes, gotTypes)

			if tt.wantSensitive {
				found := false
				for _, item := range got {
					for _, evidence := range item.Evidence {
						if evidence.Kind == "sensitive_name" {
							found = true
							require.NotEmpty(t, evidence.VariableName)
						}
					}
				}
				require.True(t, found)
			}

			if tt.name == "T3 two same-type occurrences on one line" {
				require.NotEqual(t, got[0].ID, got[1].ID)
				require.Equal(t, got[0].Location.Line, got[1].Location.Line)
				require.NotEqual(t, got[0].Evidence[0].LogicalStart, got[1].Evidence[0].LogicalStart)
				require.NotEqual(t, got[0].Evidence[0].LogicalEnd, got[1].Evidence[0].LogicalEnd)
			}
			if tt.name == "T8 multiline RUN uses logical offsets" {
				parsed, err := parser.Parse(strings.NewReader(tt.input))
				require.NoError(t, err)
				node := parsed.AST.Children[1]
				require.Equal(t, 2, node.StartLine)
				require.Equal(t, 3, node.EndLine)
				require.Contains(t, node.Original, githubCanary)
				require.Equal(t, node.StartLine, got[0].Location.Line)
				var patternEvidence *finding.Evidence
				for i := range got[0].Evidence {
					if got[0].Evidence[i].Kind == "pattern_match" {
						patternEvidence = &got[0].Evidence[i]
					}
				}
				require.NotNil(t, patternEvidence)
				require.Equal(t, githubCanary, node.Original[patternEvidence.LogicalStart:patternEvidence.LogicalEnd])
			}
			if tt.name == "T9 backtick continuation" {
				parsed, err := parser.Parse(strings.NewReader(tt.input))
				require.NoError(t, err)
				node := parsed.AST.Children[1]
				require.Equal(t, 3, node.StartLine)
				require.Equal(t, 4, node.EndLine)
				require.Contains(t, node.Original, githubCanary)
				require.Equal(t, githubCanary, node.Original[got[0].Evidence[0].LogicalStart:got[0].Evidence[0].LogicalEnd])
			}
			if tt.name == "T11 no matching secret stays empty" {
				for _, item := range all {
					require.NotEqual(t, "DS-HIGH-ENTROPY", item.RuleID)
				}
			}
		})
	}
}

func TestDockerfileSecretReporterOutputs(t *testing.T) {
	findings := analyzeDockerfileText(t,
		"FROM scratch\nRUN printf '%s' '"+githubCanary+" "+githubCanary+"'\n")
	secretFindings := cis410(findings)
	require.Len(t, secretFindings, 2)

	for _, format := range []string{"terminal", "json", "sarif", "junit"} {
		t.Run(format, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "report.out")
			reporter, err := report.NewReporter(format, path)
			require.NoError(t, err)
			require.NoError(t, reporter.Report(findings))
			output, err := os.ReadFile(path)
			require.NoError(t, err)
			require.NotContains(t, string(output), githubCanary)

			switch format {
			case "json":
				var result struct {
					Summary struct {
						Total int `json:"total"`
					} `json:"summary"`
				}
				require.NoError(t, json.Unmarshal(output, &result))
				require.Equal(t, len(findings), result.Summary.Total)
			case "sarif":
				var result struct {
					Runs []struct {
						Results []struct {
							RuleID              string            `json:"ruleId"`
							PartialFingerprints map[string]string `json:"partialFingerprints"`
						} `json:"results"`
					} `json:"runs"`
				}
				require.NoError(t, json.Unmarshal(output, &result))
				var fingerprints []string
				for _, item := range result.Runs[0].Results {
					if item.RuleID == "CIS-4.10" {
						fingerprints = append(fingerprints, item.PartialFingerprints["primaryLocationLineHash"])
					}
				}
				require.Len(t, fingerprints, 2)
				require.NotEqual(t, fingerprints[0], fingerprints[1])
			case "junit":
				var result struct {
					Suites []struct {
						Cases []struct {
							Name      string `xml:"name,attr"`
							ClassName string `xml:"classname,attr"`
						} `xml:"testcase"`
					} `xml:"testsuite"`
				}
				require.NoError(t, xml.Unmarshal(output, &result))
				var cisCases []string
				for _, suite := range result.Suites {
					for _, testCase := range suite.Cases {
						if strings.Contains(testCase.ClassName, "CIS-4.10") {
							cisCases = append(cisCases, testCase.Name)
						}
					}
				}
				require.Len(t, cisCases, 2)
				require.Equal(t, cisCases[0], cisCases[1], "JUnit testcase identity remains unchanged")
			}
		})
	}
}

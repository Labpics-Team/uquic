package ci

import (
	"slices"
	"strings"
	"testing"
)

func TestCompleteResultExecutesOutcomePolicy(t *testing.T) {
	bash, err := gateBash()
	if err != nil {
		t.Fatal(err)
	}
	workflow := readWorkflow(t)
	gate := workflowJobs(workflow)["gate"].(map[string]any)
	script := ""
	for _, raw := range workflowSteps(gate) {
		step := raw.(map[string]any)
		env, _ := step["env"].(map[string]any)
		if env["NEEDS_RESULTS"] != nil {
			script, _ = step["run"].(string)
		}
	}
	check := func(results string, want bool) {
		t.Helper()
		_, err := runContractBash(bash, script, map[string]string{"NEEDS_RESULTS": results})
		if (err == nil) != want {
			t.Fatalf("result %q: %v", results, err)
		}
	}
	outcomes := slices.Repeat([]string{"success"}, len(dependencyNames(gate["needs"])))
	check(strings.Join(outcomes, ","), true)
	for i := range outcomes {
		outcomes[i] = "failure"
		check(strings.Join(outcomes, ","), false)
		outcomes[i] = "success"
	}
	for _, results := range []string{"", "failure", "skipped", "neutral", "cancelled", "success,skipped", "success,", "success,,success"} {
		check(results, false)
	}
}

func TestResultAdmissionRunsAfterFailuresAndCancelsWithWorkflow(t *testing.T) {
	workflow := readWorkflow(t)
	for _, tc := range []struct {
		condition any
		accepted  bool
	}{
		{"${{ !cancelled() }}", true},
		{"!cancelled()", true},
		{"${{ always() && ! cancelled() }}", true},
		{"${{ !cancelled() && always() }}", true},
		{"${{ always ( ) && ! cancelled ( ) }}", true},
		{nil, false},
		{true, false},
		{"${{ always() }}", false},
		{"${{ success() }}", false},
		{"${{ !cancelled() && success() }}", false},
		{"${{ !cancelled() || always() }}", false},
		{"${{ !cancelled() && github.ref == 'refs/heads/main' }}", false},
		{"${{ !cancelled()", false},
		{"!cancelled() }}", false},
		{"${{ !can celled() }}", false},
	} {
		workflowJobs(workflow)["gate"].(map[string]any)["if"] = tc.condition
		if err := resultGraph(workflow); (err == nil) != tc.accepted {
			t.Fatalf("result admission %v: %v", tc.condition, err)
		}
	}
}

func TestWorkflowPropertiesAllowEquivalentEdits(t *testing.T) {
	workflow := readWorkflow(t)
	workflow["name"] = "Clearer purpose"
	for name, raw := range workflowJobs(workflow) {
		job := raw.(map[string]any)
		if name != "gate" {
			job["name"] = "Clearer purpose"
		}
		job["timeout-minutes"] = 45
		for _, raw := range workflowSteps(job) {
			step := raw.(map[string]any)
			step["name"] = "Clearer description"
			if uses, ok := step["uses"].(string); ok {
				action, _, _ := strings.Cut(uses, "@")
				step["uses"] = action + "@" + strings.Repeat("a", 40)
			}
		}
	}
	if err := validate(workflow); err != nil {
		t.Fatal(err)
	}
}

func TestYAMLReusePreservesValueChecks(t *testing.T) {
	raw := strings.ReplaceAll(string(workflowSource(t, ciPath)), "\r\n", "\n")
	replace := func(source, old, replacement string) string {
		t.Helper()
		changed := strings.Replace(source, old, replacement, 1)
		if changed == source {
			t.Fatalf("YAML reuse scenario did not apply: %q", old)
		}
		return changed
	}
	raw = replace(raw, "env:\n", "env:\n  CI_ALIAS_IGNORE: &ignored '${{ false }}'\n")
	raw = replace(raw, "  build:\n", "  build:\n    continue-on-error: *ignored\n")
	workflow, err := parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if err := validate(workflow); err != nil {
		t.Fatal(err)
	}
	raw = replace(raw, "&ignored '${{ false }}'", "&ignored '${{ true }}'")
	workflow, err = parse([]byte(raw))
	if err != nil {
		t.Fatalf("alias scenario must be valid YAML: %v", err)
	}
	if workflowJobs(workflow)["build"].(map[string]any)["continue-on-error"] != "${{ true }}" {
		t.Fatal("alias did not resolve to ignored failure")
	}
	if validate(workflow) == nil {
		t.Fatal("ignored failure through alias accepted")
	}
}

func TestRequiredWorkCannotBeSkippedOrIgnored(t *testing.T) {
	for _, tc := range []struct {
		name, job, action, field string
		jobLevel                 bool
		value                    any
	}{
		{"checkout skipped", "build", "actions/checkout@", "if", false, false},
		{"compiler skipped", "build", "actions/setup-go@", "if", false, false},
		{"unit suites skipped", "ginkgo", "", "if", true, false},
		{"packet tests ignored", "integration", "", "continue-on-error", true, true},
		{"scanner skipped", "security", "", "if", false, false},
		{"scanner failure ignored", "security", "", "continue-on-error", true, "${{ true }}"},
		{"checkout failure ignored", "build", "actions/checkout@", "continue-on-error", false, "${{ true }}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			workflow := readWorkflow(t)
			job := workflowJobs(workflow)[tc.job].(map[string]any)
			if tc.jobLevel {
				job[tc.field] = tc.value
			} else {
				for _, raw := range workflowSteps(job) {
					step := raw.(map[string]any)
					uses, _ := step["uses"].(string)
					if tc.action != "" && strings.HasPrefix(uses, tc.action) || tc.action == "" && step["run"] != nil {
						step[tc.field] = tc.value
					}
				}
			}
			if validate(workflow) == nil {
				t.Fatal("required work was skipped or its failure suppressed")
			}
		})
	}
	workflow := readWorkflow(t)
	for _, name := range []string{"build", "security"} {
		job := workflowJobs(workflow)[name].(map[string]any)
		job["continue-on-error"] = "${{ false }}"
		for _, raw := range workflowSteps(job) {
			step := raw.(map[string]any)
			step["if"] = "${{ success() }}"
			step["continue-on-error"] = "${{ false }}"
		}
		job["steps"] = append(workflowSteps(job), map[string]any{
			"run": "printf 'runner diagnostics\\n'", "if": "runner.debug == '1'", "continue-on-error": "${{ true }}",
		})
	}
	if err := validate(workflow); err != nil {
		t.Fatalf("lawful success admission or optional diagnostics rejected: %v", err)
	}
}

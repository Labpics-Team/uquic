package ci

import (
	"crypto/sha1"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func parse(raw []byte) (map[string]any, error) {
	d := yaml.NewDecoder(strings.NewReader(string(raw)))
	var node yaml.Node
	if err := d.Decode(&node); err != nil {
		return nil, err
	}
	var extra yaml.Node
	if err := d.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("expected exactly one YAML document")
	}
	var inspect func(*yaml.Node) error
	inspect = func(n *yaml.Node) error {
		if n.Tag == "!!merge" || (n.Tag != "" && !strings.HasPrefix(n.Tag, "!!")) {
			return fmt.Errorf("YAML merges and custom tags are not supported")
		}
		for _, child := range n.Content {
			if err := inspect(child); err != nil {
				return err
			}
		}
		return nil
	}
	if err := inspect(&node); err != nil {
		return nil, err
	}
	var value map[string]any
	if err := node.Decode(&value); err != nil {
		return nil, err
	}
	if value == nil {
		return nil, fmt.Errorf("expected a YAML mapping")
	}
	return value, nil
}

const ciPath = "../.github/workflows/go_build.yml"

func workflowSource(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func readWorkflow(t *testing.T) map[string]any {
	t.Helper()
	root, err := parse(workflowSource(t, ciPath))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func TestNativeWorkflowContract(t *testing.T) {
	if err := validate(readWorkflow(t)); err != nil {
		t.Fatal(err)
	}
}

func TestMergeChecksBelongToRequiredWorkflow(t *testing.T) {
	dir := filepath.Dir(ciPath)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if name == filepath.Base(ciPath) || !(strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml")) {
			continue
		}
		workflow, err := parse(workflowSource(t, filepath.Join(dir, name)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		events, ok := workflow["on"].(map[string]any)
		if !ok {
			t.Fatalf("%s: invalid workflow events", name)
		}
		for _, event := range []string{"push", "pull_request", "pull_request_target", "merge_group"} {
			if _, exists := events[event]; exists {
				t.Errorf("%s: %s checks must affect the required result", name, event)
			}
		}
		for id, raw := range workflowJobs(workflow) {
			job, _ := raw.(map[string]any)
			if strings.EqualFold(id, "CI") || job["name"] == "CI" {
				t.Errorf("%s: required CI context belongs to %s", name, ciPath)
			}
		}
	}
}

func TestContractIgnoresYAMLFormatting(t *testing.T) {
	raw, err := yaml.Marshal(readWorkflow(t))
	if err != nil {
		t.Fatal(err)
	}
	workflow, err := parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := validate(workflow); err != nil {
		t.Fatal(err)
	}
}

func gateBash() (string, error) {
	if runtime.GOOS != "windows" {
		return exec.LookPath("bash")
	}
	// Windows bash из PATH может быть WSL и не передавать переменные проверки в дочерний процесс.
	var candidates []string
	if git, err := exec.LookPath("git"); err == nil {
		if resolved, err := filepath.EvalSymlinks(git); err == nil {
			git = resolved
		}
		dir := filepath.Dir(git)
		for _, relative := range []string{"bash.exe", "../bin/bash.exe", "../../bin/bash.exe"} {
			candidates = append(candidates, filepath.Join(dir, relative))
		}
	}
	for _, key := range []string{"ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"} {
		if root := os.Getenv(key); root != "" {
			if key == "LOCALAPPDATA" {
				root = filepath.Join(root, "Programs")
			}
			candidates = append(candidates, filepath.Join(root, "Git", "bin", "bash.exe"))
		}
	}
	for _, candidate := range candidates {
		if bash, err := exec.LookPath(candidate); err == nil {
			return bash, nil
		}
	}
	return "", fmt.Errorf("Git Bash is required to execute the CI gate contract")
}

func TestGateBashMissingFails(t *testing.T) {
	for _, key := range []string{"PATH", "ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"} {
		t.Setenv(key, t.TempDir())
	}
	if bash, err := gateBash(); err == nil {
		t.Fatalf("missing Bash must fail, got %s", bash)
	}
}

func TestAcceptedKeyMatchesReviewedBlob(t *testing.T) {
	fixture, err := os.ReadFile("../internal/testdata/priv.key")
	if err != nil {
		t.Fatal(err)
	}
	hash := func(data []byte) string {
		h := sha1.New()
		fmt.Fprintf(h, "blob %d%c", len(data), 0)
		h.Write(data)
		return fmt.Sprintf("%x", h.Sum(nil))
	}
	const reviewedBlob = "56b8d894dc12c146ff16e176a942b7dc44aa4562"
	if got := hash(fixture); got != reviewedBlob {
		t.Fatalf("test key fixture changed: %s", got)
	}
	if got := hash(append(append([]byte(nil), fixture...), 'x')); got == reviewedBlob {
		t.Fatal("modified test fixture would pass the allowed key check")
	}
}

// Полные пакеты не делятся по функциям. Независимый набор ниже фиксирует все
// исходные 18 self-вариантов, шесть вспомогательных пар и пять benchmark-запусков.
func integrationMatrixSet(jobs map[string]any, name string, fields []string) (map[string]bool, error) {
	minimum, latest, err := moduleGoVersions()
	if err != nil {
		return nil, err
	}
	job, ok := jobs[name].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s: missing matrix job", name)
	}
	strategy, ok := job["strategy"].(map[string]any)
	if !ok || strategy["fail-fast"] != false {
		return nil, fmt.Errorf("%s: fail-fast must remain false", name)
	}
	matrix, ok := strategy["matrix"].(map[string]any)
	if !ok || len(matrix) != 1 {
		return nil, fmt.Errorf("%s: expected only explicit include rows", name)
	}
	rows, ok := matrix["include"].([]any)
	if !ok || len(rows) == 0 {
		return nil, fmt.Errorf("%s: missing include rows", name)
	}
	result := make(map[string]bool)
	for _, value := range rows {
		row, ok := value.(map[string]any)
		if !ok || len(row) != len(fields) {
			return nil, fmt.Errorf("%s: incomplete or extra row fields", name)
		}
		tuple := make([]string, 0, len(fields))
		for _, field := range fields {
			switch field {
			case "race", "use32bit", "integration":
				value, ok := row[field].(bool)
				if !ok {
					return nil, fmt.Errorf("%s: %s must be boolean", name, field)
				}
				tuple = append(tuple, fmt.Sprint(value))
			case "version":
				value, ok := row[field].(int)
				if !ok {
					return nil, fmt.Errorf("%s: version must be an integer", name)
				}
				tuple = append(tuple, fmt.Sprint(value))
			default:
				value, ok := row[field].(string)
				if !ok || value == "" {
					return nil, fmt.Errorf("%s: %s must be a nonempty string", name, field)
				}
				if field == "go" {
					if value == minimum {
						value = "minimum"
					} else if value == latest {
						value = "latest"
					}
				}
				tuple = append(tuple, value)
			}
		}
		key := strings.Join(tuple, "|")
		if result[key] {
			return nil, fmt.Errorf("%s: duplicate case %s", name, key)
		}
		result[key] = true
	}
	return result, nil
}

func integrationCaseSet(keys ...string) map[string]bool {
	result := make(map[string]bool)
	for _, key := range keys {
		result[key] = true
	}
	return result
}

func validateIntegrationUnion(jobs map[string]any) error {
	macOSCases, err := macOSIntegrationCases(jobs)
	if err != nil {
		return err
	}
	policies := []struct {
		name   string
		fields []string
		cases  map[string]bool
	}{
		{
			"integration",
			[]string{"os", "go", "race", "use32bit", "mode", "version"},
			integrationCaseSet(
				"ubuntu|minimum|false|false|v1|1",
				"ubuntu|minimum|false|false|v2|2",
				"ubuntu|minimum|false|false|gso|1",
				"ubuntu|minimum|false|false|ecn|1",
				"ubuntu|latest|false|false|v1|1",
				"ubuntu|latest|false|false|v2|2",
				"ubuntu|latest|false|false|gso|1",
				"ubuntu|latest|false|false|ecn|1",
				"ubuntu|latest|true|false|v1|1",
				"ubuntu|latest|true|false|gso|1",
				"ubuntu|latest|false|true|v1|1",
				"ubuntu|latest|false|true|v2|2",
				"ubuntu|latest|false|true|gso|1",
				"ubuntu|latest|false|true|ecn|1",
				"windows|latest|false|false|v1|1",
				"windows|latest|false|false|v2|2",
				"macos|latest|false|false|v1|1",
				"macos|latest|false|false|v2|2",
			),
		},
		{
			"ancillary",
			[]string{"os", "go", "race", "use32bit"},
			integrationCaseSet(
				"ubuntu|minimum|false|false",
				"ubuntu|latest|false|false",
				"ubuntu|latest|true|false",
				"ubuntu|latest|false|true",
				"windows|latest|false|false",
				"macos|latest|false|false",
			),
		},
		{
			"benchmarks",
			[]string{"os", "go", "race", "use32bit"},
			integrationCaseSet(
				"ubuntu|minimum|false|false",
				"ubuntu|latest|false|false",
				"ubuntu|latest|false|true",
				"windows|latest|false|false",
				"macos|latest|false|false",
			),
		},
	}
	for _, policy := range policies {
		got, err := integrationMatrixSet(jobs, policy.name, policy.fields)
		if err != nil {
			return err
		}
		for key := range macOSCases[policy.name] {
			if got[key] {
				return fmt.Errorf("%s: duplicate case %s", policy.name, key)
			}
			got[key] = true
		}
		if !reflect.DeepEqual(got, policy.cases) {
			return fmt.Errorf("%s: complete invocation union changed", policy.name)
		}
		job := jobs[policy.name].(map[string]any)
		env, _ := job["env"].(map[string]any)
		if env["DEBUG"] != false || env["TIMESCALE_FACTOR"] != 3 {
			return fmt.Errorf("%s: integration timing or qlog environment changed", policy.name)
		}

	}
	return nil
}

func TestIntegrationUnionRejectsMissingAndRepeatedCases(t *testing.T) {
	for _, name := range []string{"integration", "ancillary", "benchmarks"} {
		for _, mutation := range []string{"missing", "duplicate", "unknown row", "extra axis", "timing"} {
			t.Run(name+"/"+mutation, func(t *testing.T) {
				workflow := readWorkflow(t)
				jobs := workflow["jobs"].(map[string]any)
				if err := validateIntegrationUnion(jobs); err != nil {
					t.Fatal(err)
				}
				job := jobs[name].(map[string]any)
				matrix := job["strategy"].(map[string]any)["matrix"].(map[string]any)
				rows := matrix["include"].([]any)
				switch mutation {
				case "missing":
					matrix["include"] = rows[1:]
				case "duplicate":
					matrix["include"] = append(rows, rows[0])
				case "unknown row":
					rows[0].(map[string]any)["go"] = "unknown"
				case "extra axis":
					matrix["skip"] = []any{false, true}
				case "timing":
					job["env"].(map[string]any)["TIMESCALE_FACTOR"] = 1

				}
				if validateIntegrationUnion(jobs) == nil {
					t.Fatal("independent integration union accepted mutation")
				}
			})
		}
	}
}

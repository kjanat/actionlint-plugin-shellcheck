package host_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"actionlint.kjanat.dev/v2/internal/checking/executor"
	tools "actionlint.kjanat.dev/v2/internal/checking/scriptanalysis/contract"
	"actionlint.kjanat.dev/v2/internal/checking/scriptanalysis/registry"

	sourcepos "actionlint.kjanat.dev/v2/internal/base/sourcetext"
	"actionlint.kjanat.dev/v2/internal/input/workspace"
	pluginartifact "actionlint.kjanat.dev/v2/internal/plugins/artifacts"

	"actionlint.kjanat.dev/v2/internal/checking"
	checkinputs "actionlint.kjanat.dev/v2/internal/model/checkinputs"
	rule "actionlint.kjanat.dev/v2/internal/model/rule"
	componenthost "actionlint.kjanat.dev/v2/internal/plugins/pluginexecution/component"
	"actionlint.kjanat.dev/v2/internal/results"
)

const workflow = "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo $HOME\n      - run: |\n          [[ -n \"$HOME\" ]]\n        shell: sh\n      - run: Write-Host $x\n        shell: pwsh\n"

func pluginTools() []tools.Registration {
	return registry.Registrations(registry.ToolSelections{"shellcheck": {Command: "shellcheck", ManagedOnly: true}})
}

func pluginPath() string {
	if path := os.Getenv("ACTIONLINT_PLUGIN_SHELLCHECK"); path != "" {
		return path
	}
	return filepath.Join("..", "..", "artifacts", "plugin.wasm")
}

func load(t *testing.T) *componenthost.Plugin {
	t.Helper()
	component, err := componenthost.LoadComponentPlugin(t.Context(), pluginPath(), componenthost.Options{ReservedRules: checking.BuiltinRuleNames()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := component.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	return component
}

func analyze(t *testing.T, options string) []results.Diagnostic {
	t.Helper()
	ctx := context.Background()
	component := load(t)
	if name := component.Descriptor().Name; name != "shellcheck" {
		t.Fatalf("plugin name %q", name)
	}
	registration := results.AnalyzerRegistration{Analyzer: component}
	if options != "" {
		registration.Options = json.RawMessage(options)
	}
	result, err := checking.Analyze(ctx, checking.Options{Tools: pluginTools(), Analyzers: []results.AnalyzerRegistration{registration}}, []workspace.InputFile{{Path: "workflow.yml", Content: []byte(workflow)}})
	if err != nil {
		t.Fatal(err)
	}
	var findings []results.Diagnostic
	for _, finding := range result.Diagnostics {
		if finding.Rule == "shellcheck" {
			findings = append(findings, finding.Diagnostic)
		}
	}
	return findings
}

func TestPluginReportsShellCheckFindings(t *testing.T) {
	findings := analyze(t, "")
	if len(findings) != 2 {
		t.Fatalf("findings: %+v", findings)
	}
	quote, bashism := findings[0], findings[1]
	if quote.Code != "SC2086" || quote.Start.Line != 6 || quote.Start.Column != 19 || quote.End.Column != 24 || quote.Severity != "info" {
		t.Fatalf("quote: %+v", quote)
	}
	if len(quote.Fixes) != 1 || len(quote.Fixes[0].Edits) != 2 {
		t.Fatalf("quote fixes: %+v", quote.Fixes)
	}
	for i, column := range []int{19, 24} {
		edit := quote.Fixes[0].Edits[i]
		position := sourcepos.Position{Line: 6, Column: column}
		if edit.Path != "workflow.yml" || edit.Start != position || edit.End != position || edit.Replacement != `"` {
			t.Fatalf("quote edit: %+v", edit)
		}
	}
	if bashism.Code != "SC3010" || bashism.Start.Line != 8 || bashism.Start.Column != 11 || bashism.Severity != "warning" {
		t.Fatalf("bashism: %+v", bashism)
	}
}

func TestPluginOptionsDisableCodes(t *testing.T) {
	findings := analyze(t, `{"disable": ["SC2086"]}`)
	if len(findings) != 1 || findings[0].Code != "SC3010" {
		t.Fatalf("findings: %+v", findings)
	}
}

func TestPluginRejectsUnknownOptions(t *testing.T) {
	ctx := context.Background()
	component := load(t)
	_, err := checking.Analyze(ctx, checking.Options{Tools: pluginTools(), Analyzers: []results.AnalyzerRegistration{{Analyzer: component, Options: json.RawMessage(`{"shel": "sh"}`)}}}, []workspace.InputFile{{Path: "workflow.yml", Content: []byte(workflow)}})
	if err == nil || !strings.Contains(err.Error(), "additional properties") || !strings.Contains(err.Error(), "shel") {
		t.Fatalf("expected host schema error, got %v", err)
	}
	findings, err := executor.Run(ctx, checkinputs.AnalyzerInput{}, []results.AnalyzerRegistration{{Analyzer: component, Options: json.RawMessage(`{"shel":"sh"}`)}})
	if len(findings) != 0 || err == nil || !strings.Contains(err.Error(), "additional properties") || !strings.Contains(err.Error(), "shel") {
		t.Fatalf("expected direct host schema rejection, got %v, %v", findings, err)
	}
}

func TestPluginValidatesOptionalCheckNames(t *testing.T) {
	component := load(t)
	for _, name := range []string{"require-variable-brace", "SC2086", "2086"} {
		t.Run(name, func(t *testing.T) {
			options, err := json.Marshal(struct {
				Enable []string `json:"enable"`
			}{Enable: []string{name}})
			if err != nil {
				t.Fatal(err)
			}
			_, err = checking.Analyze(t.Context(), checking.Options{Tools: pluginTools(), Analyzers: []results.AnalyzerRegistration{{Analyzer: component, Options: options}}}, []workspace.InputFile{{Path: "workflow.yml", Content: []byte(workflow)}})
			if err == nil || !strings.Contains(err.Error(), "jsonschema validation failed") || !strings.Contains(err.Error(), "/enable/0") {
				t.Fatalf("expected schema rejection for %q, got %v", name, err)
			}
			findings, err := executor.Run(t.Context(), checkinputs.AnalyzerInput{}, []results.AnalyzerRegistration{{Analyzer: component, Options: options}})
			if len(findings) != 0 || err == nil || !strings.Contains(err.Error(), "/enable/0") {
				t.Fatalf("expected direct host schema rejection, got %v, %v", findings, err)
			}
		})
	}
	if _, err := analyzeSources(t, component, checkinputs.AnalyzerInput{Scripts: []checkinputs.Script{sourceScript("true")}, Options: json.RawMessage(`{"enable":["all"]}`)}); err != nil {
		t.Fatalf("all selector rejected: %v", err)
	}
}

type rawFixAnalyzer struct {
	results.Analyzer
	checkinputs.ToolIntegrator
	inspected bool
}

func (a *rawFixAnalyzer) AnalyzeDocument(ctx context.Context, input checkinputs.AnalyzerInput) ([]results.Diagnostic, error) {
	findings, err := a.Analyzer.AnalyzeDocument(ctx, input)
	if err != nil {
		return findings, err
	}
	for _, finding := range findings {
		for _, fix := range finding.Fixes {
			a.inspected = true
			if len(fix.Revisions) != 1 || fix.Revisions[input.Path] != input.Reference.Revision {
				return nil, fmt.Errorf("raw fix revisions = %v, want path %q revision %q", fix.Revisions, input.Path, input.Reference.Revision)
			}
			for _, edit := range fix.Edits {
				if edit.Path != input.Path {
					return nil, fmt.Errorf("raw edit path = %q, want %q", edit.Path, input.Path)
				}
			}
		}
	}
	return findings, nil
}

func TestFixRevisionsUseDeclaringPathBeforePolicy(t *testing.T) {
	component := load(t)
	checked := &rawFixAnalyzer{Analyzer: component, ToolIntegrator: component}
	_, err := checking.Analyze(t.Context(), checking.Options{Tools: pluginTools(), Analyzers: []results.AnalyzerRegistration{{Analyzer: checked}}}, []workspace.InputFile{{Path: "workflow.yml", Content: []byte(workflow)}})
	if err != nil {
		t.Fatal(err)
	}
	if !checked.inspected {
		t.Fatal("no fixes inspected")
	}
}

func TestPackagedDeclarationMatchesRuntime(t *testing.T) {
	inspected, err := pluginartifact.Resolve(t.Context(), pluginPath(), pluginartifact.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if inspected.Info.Kind != pluginartifact.Component {
		t.Fatalf("artifact kind %q", inspected.Info.Kind)
	}
	type componentDeclaration struct {
		rule.Descriptor
	}
	var declaration struct {
		ID         string                `json:"id"`
		Descriptor *componentDeclaration `json:"descriptor"`
	}
	if err := json.Unmarshal(inspected.Info.Metadata, &declaration); err != nil {
		t.Fatal(err)
	}
	component := load(t)
	descriptor := component.Descriptor()
	if declaration.ID != "shellcheck-rs" || descriptor.Name != "shellcheck" {
		t.Fatalf("package id %q, rule name %q", declaration.ID, descriptor.Name)
	}
	if !component.HasAnalyzer() || component.HasRunnerProvider() || declaration.Descriptor == nil {
		t.Fatalf("unexpected component roles or descriptor: %+v", declaration.Descriptor)
	}
	static, err := json.Marshal(declaration.Descriptor)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := json.Marshal(componentDeclaration{Descriptor: descriptor.Descriptor})
	if err != nil {
		t.Fatal(err)
	}
	staticJSON, runtimeJSON := jsontext.Value(static), jsontext.Value(actual)
	if err := staticJSON.Canonicalize(); err != nil {
		t.Fatal(err)
	}
	if err := runtimeJSON.Canonicalize(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(staticJSON, runtimeJSON) {
		t.Fatalf("static descriptor differs from runtime:\n%s\n%s", staticJSON, runtimeJSON)
	}
}

func TestPackageSidecarsAndChecksums(t *testing.T) {
	inspected, err := pluginartifact.Resolve(t.Context(), pluginPath(), pluginartifact.Options{})
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(pluginPath())
	sidecar, err := os.ReadFile(filepath.Join(dir, "metadata.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(inspected.Info.Metadata, sidecar) {
		t.Fatal("embedded metadata differs from sidecar")
	}
	manifest, err := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(manifest)), "\n")
	expected := map[string]bool{"LICENSE": false, "metadata.json": false, "plugin.wasm": false, "schema.json": false}
	if len(lines) != len(expected) {
		t.Fatalf("checksum entries: %v", lines)
	}
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) != 2 || filepath.Base(fields[1]) != fields[1] {
			t.Fatalf("invalid checksum entry %q", line)
		}
		if seen, known := expected[fields[1]]; !known || seen {
			t.Fatalf("unexpected or repeated checksum entry %q", line)
		}
		expected[fields[1]] = true
		data, err := os.ReadFile(filepath.Join(dir, fields[1]))
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprintf("%x", sha256.Sum256(data)); got != fields[0] {
			t.Fatalf("checksum for %s: %s != %s", fields[1], got, fields[0])
		}
	}
}

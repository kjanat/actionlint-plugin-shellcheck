package host_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	pluginartifact "actionlint.kjanat.dev/v2/internal/plugins/artifacts"

	"actionlint.kjanat.dev/v2/internal/results"
)

func TestManagedSourceGrantsThroughCLI(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "actionlint")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	build := exec.CommandContext(t.Context(), "go", "build", "-mod=readonly", "-o", binary, "actionlint.kjanat.dev/v2/cmd/actionlint")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build host: %v\n%s", err, output)
	}
	artifact, err := filepath.Abs(pluginPath())
	if err != nil {
		t.Fatal(err)
	}
	root, outside := t.TempDir(), t.TempDir()
	cache := t.TempDir()
	t.Setenv("LOCALAPPDATA", cache)
	t.Setenv("XDG_CACHE_HOME", cache)
	t.Setenv("HOME", cache)
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"} {
		t.Setenv(name, "http://127.0.0.1:1")
	}
	t.Setenv("NO_PROXY", "")
	if output, err := exec.CommandContext(t.Context(), "git", "init", "-q", root).CombinedOutput(); err != nil {
		t.Fatalf("init fixture: %v\n%s", err, output)
	}
	configuration, installed := installCandidate(t, binary, root, artifact)
	inside := filepath.Join(root, "sources")
	for _, dir := range []string{inside, outside} {
		if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	const original = "FLAGS='one two'\nSTABLE=one\n"
	file, outsideFile := filepath.Join(inside, "values.sh"), filepath.Join(outside, "values.sh")
	for _, name := range []string{file, outsideFile} {
		if err := os.WriteFile(name, []byte(original), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	alias, link := filepath.Join(root, "shared"), filepath.Join(root, "link")
	escape, escapeLink := filepath.Join(root, "escape"), filepath.Join(root, "escape-link")
	for name, target := range map[string]string{
		alias: inside, link: filepath.Join(inside, "sub"),
		escape: outside, escapeLink: filepath.Join(outside, "sub"),
	} {
		if err := os.Symlink(target, name); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name, grant string
		allowed     bool
	}{
		{"workspace-symlink", alias, true},
		{"workspace-symlink-parent", link + string(os.PathSeparator) + "..", true},
		{"outside-directory", outside, false},
		{"outside-symlink", escape, false},
		{"outside-symlink-parent", escapeLink + string(os.PathSeparator) + "..", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			settings := fmt.Sprintf(`%s
tools:
  ruff: false
  shellcheck:
    config:
      external-sources: true
      source-path: [%s]
`, installed, strconv.Quote(tc.grant))
			if err := os.WriteFile(configuration, []byte(settings), 0o600); err != nil {
				t.Fatal(err)
			}
			workflow := filepath.Join(root, "ci.yml")
			content := fmt.Sprintf(`on: push
permissions: {}
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: |
          . %s
          echo $FLAGS
          echo $STABLE
        working-directory: shared
`, strconv.Quote(filepath.ToSlash(tc.grant)+"/values.sh"))
			if err := os.WriteFile(workflow, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			command := exec.CommandContext(t.Context(), binary, "check", "--offline", "--json", "--no-tool", "ruff", "--config", configuration, workflow)
			command.Dir = root
			var stderr bytes.Buffer
			command.Stderr = &stderr
			output, err := command.Output()
			exitCode := 3
			if tc.allowed {
				exitCode = 0
			}
			if (err == nil) != tc.allowed || command.ProcessState == nil || command.ProcessState.ExitCode() != exitCode {
				t.Fatalf("expected exit %d: %v\n%s\n%s", exitCode, err, output, &stderr)
			}
			if !tc.allowed {
				if len(output) != 0 {
					t.Fatalf("failed analysis wrote findings to stdout: %s", output)
				}
				output = stderr.Bytes()
			}
			var result struct {
				Completed   bool                 `json:"completed"`
				Diagnostics []results.Diagnostic `json:"diagnostics"`
				Error       string               `json:"error"`
			}
			if err := json.Unmarshal(output, &result); err != nil {
				t.Fatalf("decode host result: %v\n%s", err, output)
			}
			if !tc.allowed {
				if result.Completed || len(result.Diagnostics) != 0 || !strings.Contains(result.Error, "outside workspace root") {
					t.Fatalf("workspace escape not rejected: %+v", result)
				}
				return
			}
			if !result.Completed || len(result.Diagnostics) != 1 || result.Diagnostics[0].Code != "SC2086" || result.Diagnostics[0].Severity != "info" {
				t.Fatalf("source not analyzed: %+v", result)
			}
			protect := exec.CommandContext(t.Context(), binary, "check", "--offline", "--no-tool", "ruff", "--config", configuration, "--output-file", file, "--yes", workflow)
			protect.Dir = root
			output, err = protect.CombinedOutput()
			if err == nil || protect.ProcessState == nil || protect.ProcessState.ExitCode() != 3 || !strings.Contains(string(output), "also an input") {
				t.Fatalf("source overwrite not blocked: %v\n%s", err, output)
			}
			source, err := os.ReadFile(file)
			if err != nil || string(source) != original {
				t.Fatalf("source changed: %q, %v", source, err)
			}
		})
	}
	if source, err := os.ReadFile(outsideFile); err != nil || string(source) != original {
		t.Fatalf("outside source changed: %q, %v", source, err)
	}
}

func installCandidate(t *testing.T, binary, root, artifact string) (string, []byte) {
	t.Helper()
	inspected, err := pluginartifact.Resolve(t.Context(), artifact, pluginartifact.Options{})
	if err != nil {
		t.Fatal(err)
	}
	var metadata struct {
		ID        string `json:"id"`
		Version   string `json:"plugin_version"`
		Interface string `json:"interface"`
		WITSHA256 string `json:"wit_sha256"`
	}
	if err := json.Unmarshal(inspected.Info.Metadata, &metadata); err != nil {
		t.Fatal(err)
	}
	version := "v" + metadata.Version
	const repository = "github.com/kjanat/actionlint-plugin-shellcheck"
	catalogue := t.TempDir()
	wasm, err := os.ReadFile(artifact)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"index.json":                              fmt.Appendf(nil, `{"schema_version":1,"source":"candidate","plugins":[{"name":%q,"plugin_id":%q,"manifest":"plugins/shellcheck/index.json"}]}`, repository, metadata.ID),
		"plugins/shellcheck/index.json":           fmt.Appendf(nil, `{"source":"candidate","name":%q,"plugin_id":%q,"versions":[{"version":%q,"record":"versions/plugin.json"}]}`, repository, metadata.ID, version),
		"plugins/shellcheck/versions/plugin.json": fmt.Appendf(nil, `{"source":"candidate","url":"plugin.wasm","artifact":{"kind":"component","sha256":%q,"plugin_id":%q,"plugin_version":%q,"repository":%q,"contract":%q,"metadata":%s}}`, inspected.Info.SHA256, metadata.ID, metadata.Version, repository, metadata.Interface+"#sha256="+metadata.WITSHA256, inspected.Info.Metadata),
		"plugin.wasm":                             wasm,
	}
	for name, data := range files {
		path := filepath.Join(catalogue, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	registry := url.URL{Scheme: "file", Path: "/" + strings.TrimPrefix(filepath.ToSlash(catalogue), "/") + "/"}
	install := exec.CommandContext(t.Context(), binary, "plugin", "install", repository+"@"+version, "--registry", registry.String())
	install.Dir = root
	if output, err := install.CombinedOutput(); err != nil {
		t.Fatalf("install candidate: %v\n%s", err, output)
	}
	configuration := filepath.Join(root, ".github", "actionlint.yaml")
	installed, err := os.ReadFile(configuration)
	if err != nil {
		t.Fatal(err)
	}
	return configuration, installed
}

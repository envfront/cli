package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/envfront/cli/internal/audit"
)

// pull -o must end up 0600 even when the target already exists with 0644.
func TestPullOutputFileIsPrivate(t *testing.T) {
	h := newHarness(t)
	h.f.publishDirect(map[string]string{"API_URL": "https://a"})
	out := filepath.Join(h.cwd, ".env.envfront")
	if err := os.WriteFile(out, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	h.mustRun("pull", "-o", out)
	st, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("pull -o mode = %o, want 0600", st.Mode().Perm())
	}
	b, _ := os.ReadFile(out)
	if !strings.Contains(string(b), "API_URL=https://a") {
		t.Fatalf("unexpected content %q", b)
	}
}

func TestInsecureURLWarning(t *testing.T) {
	h := newHarness(t)
	h.env["ENVFRONT_API_URL"] = "http://envfront-insecure-test.invalid"
	_, _, errs := h.run("whoami")
	if !strings.Contains(errs, "plain http") {
		t.Fatalf("expected insecure URL warning, got stderr: %s", errs)
	}
	// loopback http is fine (the fake server)
	delete(h.env, "ENVFRONT_API_URL")
	_, errs = h.mustRun("whoami")
	if strings.Contains(errs, "plain http") {
		t.Fatalf("loopback must not warn: %s", errs)
	}
}

func TestInsecureURLHelper(t *testing.T) {
	cases := map[string]bool{
		"http://localhost:8080": false, "http://127.0.0.1:8080": false, "http://[::1]:8080": false, "http://api.localhost": false,
		"https://api.envfront.app": false, "http://api.envfront.app": true, "http://10.0.0.5": true,
	}
	for u, want := range cases {
		if got := insecureURL(u); got != want {
			t.Errorf("insecureURL(%q) = %v, want %v", u, got, want)
		}
	}
}

func TestHeadsSaveAtomicAndPrivate(t *testing.T) {
	home := t.TempDir()
	hs := audit.Heads{"p/e": audit.Head{Version: 3, Hash: "sha256:aa"}}
	if err := hs.Save(home); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(audit.HeadsPath(home))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("heads mode %o", st.Mode().Perm())
	}
	entries, _ := os.ReadDir(home)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
	got, err := audit.LoadHeads(home)
	if err != nil || got["p/e"].Version != 3 {
		t.Fatalf("reload: %v %+v", err, got)
	}
}

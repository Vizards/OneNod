package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNativeEvidenceStoreDirectoryPrefixRegistration(t *testing.T) {
	root := t.TempDir()
	sessionRoot := filepath.Join(root, "sessions")
	agyDir := filepath.Join(root, "agent-binaries", "antigravity")
	v1Bin := filepath.Join(agyDir, "1.5.25", "darwin-arm64", "agy")
	v2Bin := filepath.Join(agyDir, "1.5.29", "darwin-arm64", "agy")
	siblingBin := filepath.Join(root, "agent-binaries", "antigravity-evil", "1.5.29", "darwin-arm64", "agy")
	for _, dir := range []string{sessionRoot, filepath.Dir(v1Bin), filepath.Dir(v2Bin), filepath.Dir(siblingBin)} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, bin := range []string{v1Bin, v2Bin, siblingBin} {
		if err := os.WriteFile(bin, []byte("stub"), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	store, err := newNativeEvidenceStore("agy", sessionRoot, []string{agyDir})
	if err != nil {
		t.Fatalf("newNativeEvidenceStore failed: %v", err)
	}
	defer store.root.Close()

	resolvedV1, err := filepath.EvalSymlinks(v1Bin)
	if err != nil {
		t.Fatal(err)
	}
	resolvedV2, err := filepath.EvalSymlinks(v2Bin)
	if err != nil {
		t.Fatal(err)
	}
	resolvedSibling, err := filepath.EvalSymlinks(siblingBin)
	if err != nil {
		t.Fatal(err)
	}

	if rule, ok := store.matchRuntime(resolvedV1); !ok || rule.cdhash != "" || !rule.isDir {
		t.Fatalf("expected v1 binary to match directory rule without cdhash, got %+v ok=%v", rule, ok)
	}
	if rule, ok := store.matchRuntime(resolvedV2); !ok || rule.cdhash != "" || !rule.isDir {
		t.Fatalf("expected v2 binary to match directory rule without cdhash, got %+v ok=%v", rule, ok)
	}
	if _, ok := store.matchRuntime(resolvedSibling); ok {
		t.Fatalf("expected sibling directory binary %q NOT to match prefix %q", resolvedSibling, agyDir)
	}
}

func TestNativeEvidenceStoreExactAndLegacyCDHashPin(t *testing.T) {
	root := t.TempDir()
	sessionRoot := filepath.Join(root, "sessions")
	claudeDir := filepath.Join(root, "claude-code")
	binPath := filepath.Join(claudeDir, "2.1.341", "darwin-arm64", "claude")
	for _, dir := range []string{sessionRoot, filepath.Dir(binPath)} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(binPath, []byte("stub"), 0o700); err != nil {
		t.Fatal(err)
	}
	resolvedBin, err := filepath.EvalSymlinks(binPath)
	if err != nil {
		t.Fatal(err)
	}

	cdhash := "9babb0fe81bbffba05d8963971c75e945296ce4f"
	store, err := newNativeEvidenceStore("claude", sessionRoot, []string{claudeDir, cdhash + "=" + binPath})
	if err != nil {
		t.Fatalf("newNativeEvidenceStore failed: %v", err)
	}
	defer store.root.Close()

	// Exact file pin takes precedence over directory prefix.
	rule, ok := store.matchRuntime(resolvedBin)
	if !ok || rule.isDir || rule.cdhash != cdhash {
		t.Fatalf("expected exact cdhash pin precedence, got %+v ok=%v", rule, ok)
	}

	// Reject cdhash paired with a directory.
	if _, err := newNativeEvidenceStore("claude", sessionRoot, []string{cdhash + "=" + claudeDir}); err == nil {
		t.Fatal("expected error when cdhash pin points to a directory")
	}

	// Verify overlap detection between parent directory and nested executable.
	dirRule := nativeRuntimeRule{path: filepath.Dir(filepath.Dir(resolvedBin)), isDir: true}
	fileRule := nativeRuntimeRule{path: resolvedBin, isDir: false}
	if !dirRule.overlaps(fileRule) || !fileRule.overlaps(dirRule) {
		t.Fatal("expected directory and nested file rule to report overlap")
	}
}

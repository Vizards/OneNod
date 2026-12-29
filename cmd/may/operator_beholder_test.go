package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestBeholderProtocolAndThresholdValidation(t *testing.T) {
	for _, valid := range []string{"", "auto", "openai-decisions", "gemini-decisions", "jev-decisions", "chat-completions"} {
		if !validBeholderProtocol(valid) {
			t.Fatalf("expected protocol %q to be valid", valid)
		}
	}
	for _, invalid := range []string{"decisions", "openai", " auto", "auto "} {
		if validBeholderProtocol(invalid) {
			t.Fatalf("expected protocol %q to be invalid", invalid)
		}
	}
	if got := normalizedBeholderProtocol(""); got != "auto" {
		t.Fatalf("expected empty protocol to normalize to auto, got %q", got)
	}

	for _, valid := range []string{"", "strict", "balanced", "fast", "0.50", "0.75", "0.825", "0.99"} {
		if !validBeholderDecisionThreshold(valid) {
			t.Fatalf("expected threshold %q to be valid", valid)
		}
	}
	for _, invalid := range []string{"0.49", "0.999", "1.0", "medium", " balanced"} {
		if validBeholderDecisionThreshold(invalid) {
			t.Fatalf("expected threshold %q to be invalid", invalid)
		}
	}
	if got := normalizedBeholderDecisionThreshold(""); got != "balanced" {
		t.Fatalf("expected empty threshold to normalize to balanced, got %q", got)
	}
}

func TestRenderBeholderDeploymentConfigAndDefaults(t *testing.T) {
	root := t.TempDir()
	beholderDir := filepath.Join(root, "beholder")
	gatewayDir := filepath.Join(root, "gateway")
	if err := os.MkdirAll(beholderDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(gatewayDir, 0o700); err != nil {
		t.Fatal(err)
	}
	template := `{
  "name": "__BEHOLDER_NAME__",
  "account_id": "__ACCOUNT_ID__",
  "vars": {
    "BEHOLDER_PROVIDER_URL": "__BEHOLDER_PROVIDER_URL__",
    "BEHOLDER_MODEL": "__BEHOLDER_MODEL__",
    "BEHOLDER_PROTOCOL": "__BEHOLDER_PROTOCOL__",
    "BEHOLDER_DECISION_THRESHOLD": "__BEHOLDER_DECISION_THRESHOLD__"
  }
}`
	gatewayTemplate := `{"name":"onenod-gw","services":[]}`
	if err := os.WriteFile(filepath.Join(beholderDir, "wrangler.jsonc"), []byte(template), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gatewayDir, "wrangler.jsonc"), []byte(gatewayTemplate), 0o600); err != nil {
		t.Fatal(err)
	}

	bundle := &stagedDeploymentBundle{
		Root:     root,
		Beholder: true,
	}
	bundle.Descriptor.Gateway.Config = "gateway/wrangler.jsonc"
	material := &productionInitializationMaterial{
		AccountID:    "0123456789abcdef0123456789abcdef",
		GatewayName:  "onenod-gw",
		ExecutorName: "onenod-exec",
		Beholder: &operatorBeholderReceipt{
			Worker:      "onenod-beholder-abcd1234",
			ProviderURL: "https://api.openai.com/v1/decisions",
			Model:       "gpt-6-luna",
		},
	}
	if err := renderBeholderDeploymentConfig(bundle, material); err != nil {
		t.Fatalf("renderBeholderDeploymentConfig failed: %v", err)
	}

	rendered, err := os.ReadFile(filepath.Join(beholderDir, "wrangler.jsonc"))
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Name      string            `json:"name"`
		AccountID string            `json:"account_id"`
		Vars      map[string]string `json:"vars"`
	}
	if err := json.Unmarshal(rendered, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Vars["BEHOLDER_PROTOCOL"] != "auto" || parsed.Vars["BEHOLDER_DECISION_THRESHOLD"] != "balanced" {
		t.Fatalf("unexpected default vars: %#v", parsed.Vars)
	}
	if parsed.Vars["BEHOLDER_PROVIDER_URL"] != "https://api.openai.com/v1/decisions" || parsed.Vars["BEHOLDER_MODEL"] != "gpt-6-luna" {
		t.Fatalf("unexpected provider/model vars: %#v", parsed.Vars)
	}
}

func TestCompletedBeholderTransactionAllowsReconfiguredProvider(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	opDir := filepath.Join(home, userAgentDirectoryName, "operator")
	if err := os.MkdirAll(opDir, 0o700); err != nil {
		t.Fatal(err)
	}
	tx := operatorBeholderTransaction{
		SchemaVersion:  1,
		ID:             "11111111-1111-4111-8111-111111111111",
		AccountID:      "0123456789abcdef0123456789abcdef",
		ReleaseVersion: "0.0.2-alpha.82",
		SourceCommit:   "0123456789abcdef0123456789abcdef01234567",
		ArtifactSHA:    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Worker:         "onenod-beholder-abcd1234",
		ProviderURL:    "https://old.example.com/v1/chat/completions",
		Model:          "deepseek-flash",
		GatewayBefore:  "22222222-2222-4222-8222-222222222222",
		GatewayAfter:   "33333333-3333-4333-8333-333333333333",
		WorkerAfter:    "44444444-4444-4444-8444-444444444444",
		Phase:          "complete",
		Outcome:        "complete",
		UpdatedAt:      "2026-12-29T00:00:00Z",
	}
	if err := writeAtomicPrivateJSON(filepath.Join(opDir, "beholder-transaction.json"), tx); err != nil {
		t.Fatal(err)
	}
	receipt := &operatorDeploymentReceipt{
		Beholder: &operatorBeholderReceipt{
			Worker:      "onenod-beholder-abcd1234",
			VersionID:   "55555555-5555-4555-8555-555555555555",
			ProviderURL: "https://api.openai.com/v1/decisions",
			Model:       "gpt-6-luna",
			Protocol:    "openai-decisions",
			Threshold:   "balanced",
		},
	}
	if err := ensureNoPendingBeholderTransaction(receipt); err != nil {
		t.Fatalf("expected completed transaction to allow reconfigured provider on same worker, got %v", err)
	}
}

package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParseSudoTargetUser(t *testing.T) {
	cases := []struct {
		cmd  string
		want string
	}{
		{"sudo -A -k id", "root"},
		{"sudo -A -u postgres psql", "postgres"},
		{"sudo --user=www-data ls /var/www", "www-data"},
		{"sudo -A --user admin whoami", "admin"},
	}
	for _, tc := range cases {
		if got := parseSudoTargetUser(tc.cmd); got != tc.want {
			t.Errorf("parseSudoTargetUser(%q) = %q, want %q", tc.cmd, got, tc.want)
		}
	}
}

func TestShellSingleQuote(t *testing.T) {
	if got := shellSingleQuote("/tmp/a'b c"); got != `'/tmp/a'"'"'b c'` {
		t.Fatalf("unexpected quote: %s", got)
	}
}

func TestCatalogHasField(t *testing.T) {
	item := catalogItemResult{
		ItemID: "item-1",
		Title:  "OneNod System Auth — Mac mini",
		Fields: []catalogFieldResult{
			{FieldID: "sealed_envelope", FieldType: "Concealed", Label: "Sealed Envelope"},
		},
	}
	if !catalogHasField(item, "sealed_envelope") {
		t.Fatal("expected sealed_envelope to match")
	}
	if catalogHasField(item, "password") {
		t.Fatal("unexpected match for missing field")
	}
}

func TestBrowserActionRequestOmitsVaultFields(t *testing.T) {
	req := systemAuthCreateRequest{
		Action:         "system.auth",
		IdempotencyKey: "01950000-0000-7000-8000-000000000001",
		Target: systemAuthBrowserActionTarget{
			ActionLabel: "Allow",
			Kind:        "browser.action",
			Origin:      "https://dash.cloudflare.com",
			PageTitle:   "Authorize Wrangler",
			Path:        "/oauth2/auth",
		},
	}
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	if strings.Contains(s, "item_id") || strings.Contains(s, "field_id") || strings.Contains(s, "expected_version") {
		t.Fatalf("browser.action request unexpectedly serialized Vault fields: %s", s)
	}
}

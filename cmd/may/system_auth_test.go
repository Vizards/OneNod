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
		{"sudo -A curl -u demo https://example.org", "root"},
		{"sudo -A -- df -u -h", "root"},
	}
	for _, tc := range cases {
		if got := parseSudoTargetUser(tc.cmd); got != tc.want {
			t.Errorf("parseSudoTargetUser(%q) = %q, want %q", tc.cmd, got, tc.want)
		}
	}
}

func TestRequestedHelpStopsAtDoubleDash(t *testing.T) {
	if _, ok := requestedHelp([]string{"system-auth", "sudo", "--", "df", "-h"}); ok {
		t.Fatal("expected requestedHelp to ignore -h after --")
	}
	if usage, ok := requestedHelp([]string{"system-auth", "sudo", "--help"}); !ok || !strings.Contains(usage, "system-auth") {
		t.Fatalf("expected system-auth help before --, got usage=%q ok=%v", usage, ok)
	}
}

func TestFormatSudoCommandRejectsTooLong(t *testing.T) {
	longArg := strings.Repeat("a", 520)
	if _, err := formatSudoCommand([]string{"echo", longArg}); err == nil {
		t.Fatal("expected error for sudo command exceeding 512 chars")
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

func TestHasExactCodesignIdentifier(t *testing.T) {
	valid := "Executable=/Users/test/.onenod/system-auth/OneNodSystemAuth.app/Contents/MacOS/OneNodSystemAuth\nIdentifier=dev.onenod.system-auth\nFormat=app bundle with Mach-O thin (arm64)\n"
	if !hasExactCodesignIdentifier(valid, "dev.onenod.system-auth") {
		t.Fatal("expected exact identifier to match")
	}
	suffixed := "Identifier=dev.onenod.system-auth.test\nFormat=app bundle\n"
	if hasExactCodesignIdentifier(suffixed, "dev.onenod.system-auth") {
		t.Fatal("expected suffixed identifier to be rejected")
	}
}

func TestSystemAuthUsageListsSealFlagsAndOmitsAskpass(t *testing.T) {
	if !strings.Contains(systemAuthUsage, "--item ITEM_ID") || !strings.Contains(systemAuthUsage, "--rotate-key") {
		t.Fatalf("expected seal flags in systemAuthUsage: %s", systemAuthUsage)
	}
	if strings.Contains(systemAuthUsage, "sudo-askpass") {
		t.Fatalf("expected retired sudo-askpass to be omitted from systemAuthUsage: %s", systemAuthUsage)
	}
}

func TestValidateSystemAuthSealFlags(t *testing.T) {
	if err := validateSystemAuthSealFlags("Studio", "", false); err != nil {
		t.Fatalf("unexpected error for create with --title: %v", err)
	}
	if err := validateSystemAuthSealFlags("", "item-123", true); err != nil {
		t.Fatalf("unexpected error for update with --item: %v", err)
	}
	if err := validateSystemAuthSealFlags("Office", "item-123", true); err == nil {
		t.Fatal("expected error when combining --title with --item")
	}
	if err := validateSystemAuthSealFlags("", "", true); err == nil {
		t.Fatal("expected error when --item is explicitly passed with an empty value")
	}
}

package main

import (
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

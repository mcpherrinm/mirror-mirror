package config

import (
	"os"
	"testing"
)

func TestParseCosignerList(t *testing.T) {
	// testdata/cosigners.json is a snapshot of
	// https://www.gstatic.com/mtcs/cosigners/v1/cosigners.json
	data, err := os.ReadFile("testdata/cosigners.json")
	if err != nil {
		t.Fatal(err)
	}
	list, err := ParseCosignerList(data)
	if err != nil {
		t.Fatalf("ParseCosignerList: %v", err)
	}
	if list.Version != "9.0.0" {
		t.Errorf("Version = %q, want 9.0.0", list.Version)
	}
	if len(list.Operators) != 8 || len(list.Issuers) != 13 || len(list.Mirrors) != 8 {
		t.Errorf("got %d operators, %d issuers, %d mirrors; want 8, 13, 8",
			len(list.Operators), len(list.Issuers), len(list.Mirrors))
	}
	iss := list.Issuers[0]
	if iss.FriendlyName != "mtcs.dev Test CA 2" || iss.Type != "ISSUER" ||
		iss.MaxCertLifetimeSeconds != 604800 || iss.StateHistory[0].State != StateUsable || iss.StateHistory[0].StateStart.IsZero() {
		t.Errorf("unexpected first issuer: %+v", iss)
	}
	m := list.Mirrors[0]
	if m.Type != "MIRROR" || m.SubmissionPrefix == "" || m.BaseID == "" {
		t.Errorf("unexpected first mirror: %+v", m)
	}
}

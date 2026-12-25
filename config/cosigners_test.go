package config

import (
	"os"
	"testing"
)

func TestParseCosigners(t *testing.T) {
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
	if list.Version != "10.0.6" {
		t.Errorf("Version = %q, want 10.0.6", list.Version)
	}
	if len(list.Operators) != 9 || len(list.Issuers) != 14 || len(list.Mirrors) != 9 {
		t.Errorf("got %d operators, %d issuers, %d mirrors; want 9, 14, 9",
			len(list.Operators), len(list.Issuers), len(list.Mirrors))
	}
	iss := list.Issuers[0]
	if iss.FriendlyName != "mtcs.dev Test CA 2" || iss.Type != CosignerTypeIssuer ||
		iss.MaxCertLifetimeSeconds != 604800 || iss.StateHistory[0].State != StateUsable || iss.StateHistory[0].StateStart.IsZero() ||
		iss.Realm != RealmUntrustedValidationOnly || iss.SpecVersion != SpecVersionDraft07 {
		t.Errorf("unexpected first issuer: %+v", iss)
	}
	m := list.Mirrors[0]
	if m.Type != CosignerTypeMirror || m.SubmissionPrefix == "" || m.BaseID == "" {
		t.Errorf("unexpected first mirror: %+v", m)
	}

	// testdata/cosigners.pem is a snapshot of
	// https://www.gstatic.com/mtcs/cosigners/v1/cosigners.pem
	pemData, err := os.ReadFile("testdata/cosigners.pem")
	if err != nil {
		t.Fatal(err)
	}
	keys, err := ParseCosignerKeys(pemData)
	if err != nil {
		t.Fatalf("ParseCosignerKeys: %v", err)
	}
	for _, iss := range list.Issuers {
		if keys[iss.KeySHA256] == nil {
			t.Errorf("no key for issuer %s (%s)", iss.FriendlyName, iss.KeySHA256)
		}
	}
	for _, m := range list.Mirrors {
		if keys[m.KeySHA256] == nil {
			t.Errorf("no key for mirror %s (%s)", m.FriendlyName, m.KeySHA256)
		}
	}
}

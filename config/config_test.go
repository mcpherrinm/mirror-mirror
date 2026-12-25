package config

import (
	"os"
	"strings"
	"testing"
)

func readExample(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("../config.example.json")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestParseConfig(t *testing.T) {
	example := readExample(t)
	if _, err := ParseConfig([]byte(example)); err != nil {
		t.Fatalf("parsing config.example.json: %v", err)
	}

	for _, tc := range []struct{ name, old, new, want string }{
		{"missing", `"UserAgent"`, `"DebugAddr"`, "UserAgent is required"},
		{"misspelled", `"UserAgent"`, `"UserAgnet"`, "UserAgnet"},
		{"misspelled log option", `{}`, `{"Mirrros": []}`, "Mirrros"},
		{"duplicate log", `"Logs": {`, `"Logs": {"oid/1.3.6.1.4.1.44947.6.1.0.1": {},`, "duplicate"},
		{"no keys", `"CosignerKeysFile"`, `"DebugAddr"`, "must be used together"},
		{"bad log URL", `{}`, `{"URL": "example.com/log"}`, "invalid URL"},
		{"bad mirror URL", `"Logs"`, `"Mirrors": [{"VKey": "x"}], "Logs"`, "invalid URL"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := strings.Replace(example, tc.old, tc.new, 1)
			if _, err := ParseConfig([]byte(data)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got error %v, want one containing %q", err, tc.want)
			}
		})
	}
}

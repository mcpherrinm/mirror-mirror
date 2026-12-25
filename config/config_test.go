package config

import (
	"os"
	"strings"
	"testing"
)

func TestParseConfig(t *testing.T) {
	example, err := os.ReadFile("../config.example.json")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseConfig(example)
	if err != nil {
		t.Fatalf("parsing config.example.json: %v", err)
	}
	if len(cfg.Logs) != 1 || cfg.Logs[0] != (Log{Issuer: "44947.6.1", Number: 1}) {
		t.Errorf("unexpected logs: %+v", cfg.Logs)
	}

	for _, tc := range []struct{ name, old, new, want string }{
		{"missing", `"UserAgent"`, `"DebugAddr"`, "UserAgent is required"},
		{"misspelled", `"UserAgent"`, `"UserAgnet"`, "UserAgnet"},
		{"duplicate log", `"Logs": [`, `"Logs": [{"Issuer": "44947.6.1", "Number": 1},`, "listed twice"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := strings.Replace(string(example), tc.old, tc.new, 1)
			if _, err := ParseConfig([]byte(data)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got error %v, want one containing %q", err, tc.want)
			}
		})
	}
}

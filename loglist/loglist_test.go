package loglist

import (
	"crypto/rand"
	"os"
	"strings"
	"testing"

	"golang.org/x/mod/sumdb/note"
)

func TestParse(t *testing.T) {
	// testdata/stg.log-list.txt is a snapshot of
	// https://raw.githubusercontent.com/letsencrypt/ct-log-metadata/refs/heads/main/mirror/stg.log-list.txt
	data, err := os.ReadFile("testdata/stg.log-list.txt")
	if err != nil {
		t.Fatal(err)
	}
	logs, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 2 {
		t.Fatalf("got %d logs, want 2", len(logs))
	}
	l := logs[1]
	if l.Verifier.Name() != "oid/1.3.6.1.4.1.44947.6.2" || l.Origin != "oid/1.3.6.1.4.1.44947.6.2.0.1" ||
		l.QPD != 86400 || l.Contact != "sre@letsencrypt.org" {
		t.Errorf("unexpected second log: %+v", l)
	}
}

func TestParseFormat(t *testing.T) {
	_, vkey, err := note.GenerateKey(rand.Reader, "example.com/log")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, list string
		origins    string // comma-separated
		err        string
	}{
		{"default origin", "logs/v0\nvkey KEY\nqpd 1\ncontact a b\n", "example.com/log", ""},
		{"comments and whitespace", "# hi\r\n\r\n logs/v0\t\r\nvkey KEY\r\n #x\r\n  origin o\r\nqpd 2147483647\r\ncontact a", "o", ""},
		{"two logs", "logs/v0\nvkey KEY\nqpd 1\ncontact a\nvkey KEY\norigin o\nqpd 1\ncontact a\n", "example.com/log,o", ""},
		{"no logs", "logs/v0\n", "", ""},

		{"empty", "# hi\n", "", "empty"},
		{"no header", "vkey KEY\n", "", "line 1: got"},
		{"bad key", "logs/v0\n\nvkey example.com+12345678+AAAA\n", "", "line 3: parsing vkey"},
		{"wrong order", "logs/v0\nvkey KEY\nqpd 1\norigin o\ncontact a\n", "", `line 4: unexpected "origin" after "qpd"`},
		{"missing qpd", "logs/v0\nvkey KEY\ncontact a\n", "", `line 3: unexpected "contact" after "vkey"`},
		{"missing contact", "logs/v0\nvkey KEY\nqpd 1\nvkey KEY\n", "", `line 4: unexpected "vkey" after "qpd"`},
		{"truncated", "logs/v0\nvkey KEY\nqpd 1\n", "", `ends in the middle of a log`},
		{"no value", "logs/v0\nvkey KEY\norigin\n", "", `line 3: "origin" has no value`},
		{"duplicate", "logs/v0\nvkey KEY\nqpd 1\ncontact a\nvkey KEY\nqpd 1\ncontact a\n", "", "line 7: duplicate"},
		{"zero qpd", "logs/v0\nvkey KEY\nqpd 0\n", "", "invalid qpd"},
		{"large qpd", "logs/v0\nvkey KEY\nqpd 2147483648\n", "", "invalid qpd"},
		{"leading zero qpd", "logs/v0\nvkey KEY\nqpd 01\n", "", "invalid qpd"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs, err := Parse([]byte(strings.ReplaceAll(tc.list, "KEY", vkey)))
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Errorf("got error %v, want one containing %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var origins []string
			for _, l := range logs {
				origins = append(origins, l.Origin)
			}
			if got := strings.Join(origins, ","); got != tc.origins {
				t.Errorf("got origins %q, want %q", got, tc.origins)
			}
		})
	}
}

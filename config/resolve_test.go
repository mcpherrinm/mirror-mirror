package config

import (
	"crypto/mldsa"
	"encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"filippo.io/torchwood"
)

const (
	leLog    = "oid/1.3.6.1.4.1.44947.6.1.0.1"
	leMirror = "oid/1.3.6.1.4.1.44947.8.1"
)

func newVKey(t *testing.T, name string) string {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	signer, err := torchwood.NewCosignatureSigner(name, key)
	if err != nil {
		t.Fatal(err)
	}
	return signer.Verifier().String()
}

func writeLogList(t *testing.T, vkey, origin string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "list.txt")
	list := fmt.Sprintf("logs/v0\nvkey %s\norigin %s\nqpd 1\ncontact x\n", vkey, origin)
	if err := os.WriteFile(path, []byte(list), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestResolveExample(t *testing.T) {
	cfg, err := ParseConfig([]byte(strings.ReplaceAll(readExample(t), `"config/testdata/`, `"testdata/`)))
	if err != nil {
		t.Fatal(err)
	}
	logs, err := cfg.ResolveLogs()
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != len(cfg.Logs) {
		t.Errorf("got %d logs, want %d", len(logs), len(cfg.Logs))
	}
}

func TestResolveLogs(t *testing.T) {
	const listedLog = "example.com/log/1"
	list := writeLogList(t, newVKey(t, "example.com/log"), listedLog)
	extra := MirrorConfig{VKey: newVKey(t, "example.com/mirror"), URL: "https://mirror.example.com"}

	for _, tc := range []struct {
		name    string
		origin  string
		log     LogConfig
		lists   []string
		mirrors []MirrorConfig
		url     string
		want    string // names of mirrors, or "all"
		err     string
	}{
		{name: "defaults", origin: leLog, url: "https://log.mtc.stg.letsencrypt.org/44947.6.1/1", want: "all"},
		{name: "one mirror", origin: leLog, log: LogConfig{Mirrors: []string{leMirror}},
			url: "https://log.mtc.stg.letsencrypt.org/44947.6.1/1", want: leMirror},
		{name: "no mirrors", origin: leLog, log: LogConfig{Mirrors: []string{}},
			url: "https://log.mtc.stg.letsencrypt.org/44947.6.1/1"},
		{name: "URL override", origin: leLog, log: LogConfig{URL: "https://example.com/log"},
			url: "https://example.com/log", want: "all"},
		{name: "extra mirror", origin: leLog, log: LogConfig{Mirrors: []string{"example.com/mirror"}},
			mirrors: []MirrorConfig{extra}, url: "https://log.mtc.stg.letsencrypt.org/44947.6.1/1", want: "example.com/mirror"},
		{name: "log list", origin: listedLog, lists: []string{list}, want: "all"},
		{name: "log list with URL", origin: listedLog, lists: []string{list},
			log: LogConfig{URL: "https://example.com/log"}, url: "https://example.com/log", want: "all"},
		{name: "in both lists", origin: leLog, lists: []string{"../loglist/testdata/stg.log-list.txt"},
			url: "https://log.mtc.stg.letsencrypt.org/44947.6.1/1", want: "all"},

		{name: "unknown log", origin: listedLog, err: "not from an issuer"},
		{name: "similar issuer", origin: "oid/1.3.6.1.4.1.44947.6.1.0.01", err: "not from an issuer"},
		{name: "unknown mirror", origin: leLog, log: LogConfig{Mirrors: []string{"44947.8.1"}}, err: "unknown mirror"},
		{name: "repeated mirror", origin: leLog, log: LogConfig{Mirrors: []string{leMirror, leMirror}}, err: "listed twice"},
		{name: "nowhere to read from", origin: listedLog, lists: []string{list}, log: LogConfig{Mirrors: []string{}}, err: "nowhere"},
		{name: "duplicate mirror", origin: leLog, mirrors: []MirrorConfig{extra, extra}, err: "more than one mirror"},
		{name: "conflicting keys", origin: leLog,
			lists: []string{writeLogList(t, newVKey(t, "oid/1.3.6.1.4.1.44947.6.1"), leLog)}, err: "different keys"},
		{name: "conflicting lists", origin: listedLog,
			lists: []string{list, writeLogList(t, newVKey(t, "example.com/log"), listedLog)}, err: "different key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{
				CosignersFile:    "testdata/cosigners.json",
				CosignerKeysFile: "testdata/cosigners.pem",
				LogListFiles:     tc.lists,
				Mirrors:          tc.mirrors,
				Logs:             map[string]LogConfig{tc.origin: tc.log},
			}
			logs, err := cfg.ResolveLogs()
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Errorf("got error %v, want one containing %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			l := logs[0]
			if l.Origin != tc.origin || l.Verifier == nil || l.URL != tc.url {
				t.Errorf("got origin %q, verifier %v, URL %q; want URL %q", l.Origin, l.Verifier, l.URL, tc.url)
			}
			if tc.want == "all" {
				if len(l.Mirrors) != 9 {
					t.Errorf("got %d mirrors, want all 9", len(l.Mirrors))
				}
				return
			}
			var names []string
			for _, m := range l.Mirrors {
				names = append(names, m.Verifier.Name())
			}
			if got := strings.Join(names, ","); got != tc.want {
				t.Errorf("got mirrors %q, want %q", got, tc.want)
			}
		})
	}
}

func TestResolvePushMirrors(t *testing.T) {
	vkey := newVKey(t, "example.com/mirror")
	for _, tc := range []struct {
		name  string
		extra MirrorConfig
		push  []string
		want  []string // submission URLs
		err   string
	}{
		{name: "default is none"},
		{name: "listed and extra", extra: MirrorConfig{SubmissionURL: "https://submit.example.com"},
			push: []string{leMirror, "example.com/mirror"},
			want: []string{"https://log.twig.mtc.letsencrypt.org", "https://submit.example.com"}},
		{name: "no submission URL", push: []string{"example.com/mirror"}, err: "no submission URL"},
		{name: "unknown", push: []string{"example.com/other"}, err: "unknown mirror"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.extra.VKey, tc.extra.URL = vkey, "https://mirror.example.com"
			cfg := &Config{
				CosignersFile:    "testdata/cosigners.json",
				CosignerKeysFile: "testdata/cosigners.pem",
				Mirrors:          []MirrorConfig{tc.extra},
				Logs:             map[string]LogConfig{leLog: {Mirrors: []string{}, PushMirrors: tc.push}},
			}
			logs, err := cfg.ResolveLogs()
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Errorf("got error %v, want one containing %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, m := range logs[0].PushMirrors {
				got = append(got, m.SubmissionURL)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("got submission URLs %q, want %q", got, tc.want)
			}
		})
	}
}

func TestResolveLogsRealm(t *testing.T) {
	// Move an issuer and a mirror to the other realm.
	data, err := os.ReadFile("testdata/cosigners.json")
	if err != nil {
		t.Fatal(err)
	}
	list, err := ParseCosignerList(data)
	if err != nil {
		t.Fatal(err)
	}
	for i := range list.Issuers {
		if list.Issuers[i].BaseID == "44947.6.1" {
			list.Issuers[i].Realm = RealmPubliclyTrusted
		}
	}
	for i := range list.Mirrors {
		if list.Mirrors[i].BaseID == "44947.8.1" {
			list.Mirrors[i].Realm = RealmPubliclyTrusted
		}
	}
	data, err = json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "cosigners.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	const (
		testLog    = "oid/1.3.6.1.4.1.44947.6.2.0.1"
		testMirror = "oid/1.3.6.1.4.1.66252.128.0"
		listedLog  = "example.com/log/1"
	)
	cfg := &Config{
		CosignersFile:    path,
		CosignerKeysFile: "testdata/cosigners.pem",
		LogListFiles:     []string{writeLogList(t, newVKey(t, "example.com/log"), listedLog)},
		Mirrors:          []MirrorConfig{{VKey: newVKey(t, "example.com/mirror"), URL: "https://mirror.example.com"}},
	}
	for _, tc := range []struct {
		name, origin string
		mirrors      []string
		want         int
		trusted      bool // whether the publicly trusted mirror is included
	}{
		// All of these include the additional mirror, as its realm is unknown.
		{"trusted log", leLog, nil, 1 + 1, true},
		{"test log", testLog, nil, 8 + 1, false},
		{"unknown realm", listedLog, nil, 9 + 1, true},

		{"explicitly another realm", leLog, []string{testMirror}, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg.Logs = map[string]LogConfig{tc.origin: {Mirrors: tc.mirrors}}
			logs, err := cfg.ResolveLogs()
			if err != nil {
				t.Fatal(err)
			}
			if got := len(logs[0].Mirrors); got != tc.want {
				t.Errorf("got %d mirrors, want %d", got, tc.want)
			}
			if got := findMirror(logs[0].Mirrors, leMirror) != nil; got != tc.trusted {
				t.Errorf("publicly trusted mirror included: %v, want %v", got, tc.trusted)
			}
		})
	}
}

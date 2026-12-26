package config

import (
	"crypto"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"

	"mcpherrin.ca/mirror-mirror/loglist"
)

// Log is a log to mirror, with everything needed to do so.
type Log struct {
	Origin   string
	Verifier note.Verifier
	URL      string // of the log itself; empty to only read from mirrors
	Mirrors  []*LogMirror

	// PushMirrors are the mirrors to push the log to.
	PushMirrors []*LogMirror
}

// LogMirror is a mirror that logs can be read from, or pushed to. Logs with the same mirror
// have the same pointer.
type LogMirror struct {
	Verifier note.Verifier
	URL      string
	Realm    Realm // empty if unknown

	SubmissionURL string // empty if unknown
}

// Trust Anchor IDs are OIDs relative to this
const privateEnterpriseNumbers = "oid/1.3.6.1.4.1."

// ResolveLogs combines the config with the files that it refers to, returning
// the logs to mirror in order of their origins.
func (c *Config) ResolveLogs() ([]Log, error) {
	cosigners, keys, err := c.readCosigners()
	if err != nil {
		return nil, err
	}
	listed, err := c.readLogLists()
	if err != nil {
		return nil, err
	}
	mirrors, err := c.resolveMirrors(cosigners, keys)
	if err != nil {
		return nil, err
	}

	var logs []Log
	for _, origin := range slices.Sorted(maps.Keys(c.Logs)) {
		l, err := resolveLog(origin, c.Logs[origin], cosigners, keys, listed, mirrors)
		if err != nil {
			return nil, fmt.Errorf("log %q: %w", origin, err)
		}
		logs = append(logs, l)
	}
	return logs, nil
}

func (c *Config) readCosigners() (*CosignerList, map[string]crypto.PublicKey, error) {
	if c.CosignersFile == "" {
		return &CosignerList{}, nil, nil
	}
	data, err := os.ReadFile(c.CosignersFile)
	if err != nil {
		return nil, nil, fmt.Errorf("reading cosigners: %w", err)
	}
	cosigners, err := ParseCosignerList(data)
	if err != nil {
		return nil, nil, fmt.Errorf("parsing cosigners: %w", err)
	}
	data, err = os.ReadFile(c.CosignerKeysFile)
	if err != nil {
		return nil, nil, fmt.Errorf("reading cosigner keys: %w", err)
	}
	keys, err := ParseCosignerKeys(data)
	if err != nil {
		return nil, nil, fmt.Errorf("parsing cosigner keys: %w", err)
	}
	return cosigners, keys, nil
}

// readLogLists returns the verifiers from all of the log lists, by origin.
func (c *Config) readLogLists() (map[string]note.Verifier, error) {
	verifiers := make(map[string]note.Verifier)
	for _, path := range c.LogListFiles {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("reading log list: %w", err)
		}
		logs, err := loglist.Parse(data)
		if err != nil {
			return nil, fmt.Errorf("parsing log list %s: %w", path, err)
		}
		for _, l := range logs {
			if v, ok := verifiers[l.Origin]; ok && !sameKey(v, l.Verifier) {
				return nil, fmt.Errorf("log list %s has a different key for %q than an earlier one", path, l.Origin)
			}
			verifiers[l.Origin] = l.Verifier
		}
	}
	return verifiers, nil
}

// resolveMirrors returns all mirrors, whether or not any log uses them.
func (c *Config) resolveMirrors(cosigners *CosignerList, keys map[string]crypto.PublicKey) ([]*LogMirror, error) {
	var mirrors []*LogMirror
	for _, m := range cosigners.Mirrors {
		verifier, err := m.verifier(keys)
		if err != nil {
			return nil, err
		}
		mirrors = append(mirrors, &LogMirror{Verifier: verifier, URL: m.BaseURL, Realm: m.Realm, SubmissionURL: m.SubmissionPrefix})
	}
	for _, m := range c.Mirrors {
		verifier, err := torchwood.NewCosignatureVerifier(m.VKey)
		if err != nil {
			return nil, fmt.Errorf("mirror %.60q: parsing VKey: %w", m.VKey, err)
		}
		if findMirror(mirrors, verifier.Name()) != nil {
			return nil, fmt.Errorf("there is more than one mirror named %q", verifier.Name())
		}
		mirrors = append(mirrors, &LogMirror{Verifier: verifier, URL: m.URL, SubmissionURL: m.SubmissionURL})
	}
	return mirrors, nil
}

func resolveLog(origin string, cfg LogConfig, cosigners *CosignerList, keys map[string]crypto.PublicKey, listed map[string]note.Verifier, mirrors []*LogMirror) (Log, error) {
	l := Log{Origin: origin, Verifier: listed[origin]}
	var realm Realm // empty if unknown
	for _, issuer := range cosigners.Issuers {
		number, ok := issuer.logNumber(origin)
		if !ok {
			continue
		}
		verifier, err := issuer.verifier(keys)
		if err != nil {
			return Log{}, err
		}
		if l.Verifier != nil && !sameKey(l.Verifier, verifier) {
			return Log{}, errors.New("the cosigner list and log list have different keys")
		}
		l.Verifier = verifier
		realm = issuer.Realm
		l.URL = fmt.Sprintf("%s/%d", strings.TrimSuffix(issuer.BaseURL, "/"), number)
	}
	if l.Verifier == nil {
		return Log{}, errors.New("not from an issuer in the cosigner list, or in a log list")
	}
	if cfg.URL != "" {
		l.URL = cfg.URL
	}
	if cfg.Mirrors == nil {
		for _, m := range mirrors {
			if m.Realm == realm || m.Realm == "" || realm == "" {
				l.Mirrors = append(l.Mirrors, m)
			}
		}
	} else {
		var err error
		if l.Mirrors, err = findMirrors(mirrors, cfg.Mirrors); err != nil {
			return Log{}, err
		}
	}
	var err error
	if l.PushMirrors, err = findMirrors(mirrors, cfg.PushMirrors); err != nil {
		return Log{}, fmt.Errorf("PushMirrors: %w", err)
	}
	for _, m := range l.PushMirrors {
		if m.SubmissionURL == "" {
			return Log{}, fmt.Errorf("PushMirrors: mirror %q has no submission URL", m.Verifier.Name())
		}
	}
	if l.URL == "" && len(l.Mirrors) == 0 {
		return Log{}, errors.New("nowhere to read it from, as it has no URL or mirrors")
	}
	return l, nil
}

// findMirrors returns the mirrors with the given names.
func findMirrors(mirrors []*LogMirror, names []string) ([]*LogMirror, error) {
	var found []*LogMirror
	for _, name := range names {
		m := findMirror(mirrors, name)
		if m == nil {
			return nil, fmt.Errorf("unknown mirror %q", name)
		}
		if slices.Contains(found, m) {
			return nil, fmt.Errorf("mirror %q is listed twice", name)
		}
		found = append(found, m)
	}
	return found, nil
}

func findMirror(mirrors []*LogMirror, name string) *LogMirror {
	for _, m := range mirrors {
		if m.Verifier.Name() == name {
			return m
		}
	}
	return nil
}

func sameKey(a, b note.Verifier) bool {
	return a.Name() == b.Name() && a.KeyHash() == b.KeyHash()
}

// verifier returns the signer's verifier. Its key should be in keys.
func (s *Signer) verifier(keys map[string]crypto.PublicKey) (note.Verifier, error) {
	key, ok := keys[s.KeySHA256]
	if !ok {
		return nil, fmt.Errorf("no key %s for cosigner %s", s.KeySHA256, s.BaseID)
	}
	verifier, err := torchwood.NewCosignatureVerifierFromKey(privateEnterpriseNumbers+s.BaseID, key)
	if err != nil {
		return nil, fmt.Errorf("creating verifier for cosigner %s: %w", s.BaseID, err)
	}
	return verifier, nil
}

// logNumber returns which of the issuer's logs has the origin, if any does.
func (i *Issuer) logNumber(origin string) (uint64, bool) {
	s, ok := strings.CutPrefix(origin, privateEnterpriseNumbers+i.BaseID+".0.")
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 10, 64)
	// Formatting it again checks for leading zeroes.
	return n, err == nil && strconv.FormatUint(n, 10) == s
}

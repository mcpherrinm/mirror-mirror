package config

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/url"
	"time"
)

// Config is the main mirror-mirror config file JSON
type Config struct {
	// DataDir is the root of where all mirror-mirror content is stored
	DataDir string

	// ListenAddr that mirror-mirror serves its content on, over HTTP. It isn't
	// served if this is empty.
	ListenAddr string

	// DebugAddr serves internal debug data, including metrics and debug.
	DebugAddr string

	// UserAgent is sent with all requests to issuers and mirrors. Operators may
	// require it to have contact information.
	UserAgent string

	// CosignersFile is the optional path of a cosigner list, see CosignerList.
	// It provides the keys and URLs of issuers' logs, and mirrors.
	CosignersFile string

	// CosignerKeysFile is the path of a PEM file with the cosigners' keys. It's
	// required if there is a CosignersFile.
	CosignerKeysFile string

	// LogListFiles are optional paths of log lists, see the loglist package. They
	// provide the keys of logs, but not their URLs.
	LogListFiles []string

	// PollInterval is how long to wait between checks of a log for new entries.
	PollInterval time.Duration

	// PushDelay is how long a mirror in a log's PushMirrors can be missing
	// a checkpoint that we have before we push to it. This allows us to only be a
	// backup for whatever usually keeps it up to date.
	PushDelay time.Duration

	// Mirrors are additional to those in the cosigner list.
	Mirrors []MirrorConfig

	// Logs to mirror, by origin. Each must be from an issuer in the cosigner list,
	// or be in a log list.
	Logs map[string]LogConfig
}

// MirrorConfig is a mirror that isn't in the cosigner list.
type MirrorConfig struct {
	// VKey is the mirror's name and public key, as a c2sp.org/signed-note
	// verifier key.
	VKey string

	// URL is the mirror's monitoring prefix.
	URL string

	// SubmissionURL is the mirror's submission prefix. It's only required if the
	// mirror is in a log's PushMirrors.
	SubmissionURL string
}

// LogConfig is how to mirror a log. The zero value is a reasonable default.
type LogConfig struct {
	// URL is where the log itself is served, without a trailing /checkpoint. It
	// overrides the one from the cosigner list. If there's neither, the log is
	// only read from mirrors.
	URL string

	// Mirrors are the names of mirrors to read the log from, such as
	// "oid/1.3.6.1.4.1.44947.8.1". These can be in any realm. If it's an empty
	// list, no mirrors are used.
	//
	// If it's missing, all mirrors in the log's realm are tried. Realms are from
	// the cosigner list, so mirrors that aren't in it are tried for every log, and
	// logs that aren't in it try every mirror.
	Mirrors []string

	// PushMirrors are the names of mirrors to push the log to when they've fallen
	// behind us. They don't have to be in Mirrors. If it's missing, the log isn't
	// pushed anywhere.
	PushMirrors []string
}

// ParseConfig parses and validates a config.json document.
func ParseConfig(data []byte) (*Config, error) {
	var cfg Config
	if err := json.Unmarshal(data, &cfg,
		json.RejectUnknownMembers(true),
		json.WithUnmarshalers(json.UnmarshalFunc(unmarshalDuration)),
	); err != nil {
		return nil, err
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) validate() error {
	var errs []error
	for _, field := range []struct{ name, value string }{
		{"DataDir", c.DataDir},
		{"UserAgent", c.UserAgent},
	} {
		if field.value == "" {
			errs = append(errs, fmt.Errorf("%s is required", field.name))
		}
	}
	if (c.CosignersFile == "") != (c.CosignerKeysFile == "") {
		errs = append(errs, errors.New("CosignersFile and CosignerKeysFile must be used together"))
	}
	if c.PollInterval < time.Minute {
		errs = append(errs, errors.New("PollInterval must be at least one minute"))
	}
	if c.PushDelay < 0 {
		errs = append(errs, errors.New("PushDelay must not be negative"))
	}
	if len(c.Logs) == 0 {
		errs = append(errs, errors.New("Logs must have at least one log"))
	}
	for _, m := range c.Mirrors {
		if err := validateURL(m.URL); err != nil {
			errs = append(errs, fmt.Errorf("mirror %.60q: %w", m.VKey, err))
		}
		if m.SubmissionURL != "" {
			if err := validateURL(m.SubmissionURL); err != nil {
				errs = append(errs, fmt.Errorf("mirror %.60q: %w", m.VKey, err))
			}
		}
	}
	for origin, l := range c.Logs {
		if l.URL == "" {
			continue
		}
		if err := validateURL(l.URL); err != nil {
			errs = append(errs, fmt.Errorf("log %q: %w", origin, err))
		}
	}
	return errors.Join(errs...)
}

func unmarshalDuration(data []byte, d *time.Duration) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = parsed
	return nil
}

func validateURL(s string) error {
	u, err := url.Parse(s)
	if err != nil {
		return err
	}
	if u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("invalid URL %q", s)
	}
	return nil
}

package config

import (
	"encoding/json/v2"
	"errors"
	"fmt"
)

// Config is the main mirror-mirror config file JSON
type Config struct {
	// DataDir is the root of where all mirror-mirror content is stored
	DataDir string

	// ListenAddr that mirror-mirror serves its content
	ListenAddr string

	// DebugAddr serves internal debug data, including metrics and debug.
	DebugAddr string

	// UserAgent is sent with all requests to issuers and mirrors. Operators may
	// require it to have contact information.
	UserAgent string

	// CosignersFile is the path of a cosigner list, see CosignerList.
	// All of its mirrors are used as sources.
	CosignersFile string

	// CosignerKeysFile is the path of a PEM file with the cosigners' keys.
	CosignerKeysFile string

	// PollSeconds is how long to wait between checks of a log for new entries.
	PollSeconds int

	// Logs to mirror.
	Logs []Log
}

// Log identifies a log to mirror.
type Log struct {
	// Issuer is the BaseID of an issuer in the cosigner list.
	Issuer string

	// Number is which of the issuer's logs this is.
	Number uint64
}

// ParseConfig parses and validates a config.json document.
func ParseConfig(data []byte) (*Config, error) {
	var cfg Config
	// Otherwise a misspelled name would be silently ignored.
	if err := json.Unmarshal(data, &cfg, json.RejectUnknownMembers(true)); err != nil {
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
		{"CosignersFile", c.CosignersFile},
		{"CosignerKeysFile", c.CosignerKeysFile},
	} {
		if field.value == "" {
			errs = append(errs, fmt.Errorf("%s is required", field.name))
		}
	}
	if c.PollSeconds <= 0 {
		errs = append(errs, errors.New("PollSeconds must be positive"))
	}
	if len(c.Logs) == 0 {
		errs = append(errs, errors.New("Logs must have at least one log"))
	}
	seen := make(map[Log]bool)
	for _, l := range c.Logs {
		if seen[l] {
			errs = append(errs, fmt.Errorf("log %d of issuer %q is listed twice", l.Number, l.Issuer))
		}
		seen[l] = true
	}
	return errors.Join(errs...)
}

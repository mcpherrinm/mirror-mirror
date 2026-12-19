package config

import "encoding/json/v2"

// Config is the main mirror-mirror config file JSON
type Config struct {
	// DataDir is the root of where all mirror-mirror content is stored
	DataDir string

	// ListenAddr that mirror-mirror serves its content
	ListenAddr string

	// DebugAddr serves internal debug data, including metrics and debug.
	DebugAddr string
}

// ParseConfig parses a config.json document.
func ParseConfig(data []byte) (*Config, error) {
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

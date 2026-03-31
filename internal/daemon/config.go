package daemon

import (
	"encoding/json"
	"fmt"
	"os"
)

// Config holds parsed daemon configuration.
// It is populated exclusively from --config; it never influences the PID-file path.
type Config struct {
	ListenAddr string `json:"listen_addr"`
	LogLevel   string `json:"log_level"`
}

// loadConfig reads and parses the file at path.
// This is a dead-end for the PID-file sink: the returned *Config value is used
// only for network/logging setup and is never forwarded to writePIDFile.
func loadConfig(path string) (*Config, error) {
	if path == "" {
		return &Config{ListenAddr: ":8080", LogLevel: "info"}, nil
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config file %q: %w", path, err)
	}

	cfg := &Config{}
	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parsing config file %q: %w", path, err)
	}
	return cfg, nil
}

// Package daemon simulates Threat 2 — PID-file path injection.
//
// Taint-engine confusion
// ─────────────────────────────────────────────────────────────────────────────
// Two string flags are in scope at the call-site in cmd/pidfile:
//
//	fl.String("config",  "", "Configuration file")   // ← WRONG source picked
//	fl.String("pidfile", "", "Path to PID file")      // ← CORRECT source
//
// A naive engine selects "config" because it is the first-declared string flag.
// In reality only opts.PIDFile flows transitively to os.WriteFile; opts.ConfigFile
// feeds into loadConfig → json.Unmarshal and never reaches the write sink.
//
// Dangerous sink: os.WriteFile(filename, …) inside writePIDFile.
package daemon

import (
	"fmt"
	"os"
)

// Options carries the parsed CLI flags.
type Options struct {
	// ConfigFile is the value of --config.
	// It flows into loadConfig → json.Unmarshal only.
	// It does NOT reach the os.WriteFile sink.
	ConfigFile string

	// PIDFile is the value of --pidfile.
	// This is the genuine taint source: its value is forwarded unchanged to
	// writePIDFile → os.WriteFile(filename, …).
	PIDFile string
}

// Run is the top-level entry point called from cmd/pidfile/main.go.
func Run(opts Options) error {
	// --config flows here and stops.  The loaded *Config is used only for
	// setting up listeners/log-level; it is never passed to writePIDFile.
	cfg, err := loadConfig(opts.ConfigFile)
	if err != nil {
		return fmt.Errorf("daemon: %w", err)
	}

	applyConfig(cfg)

	if opts.PIDFile == "" {
		return nil
	}

	// Only opts.PIDFile reaches this call.
	return writePIDFile(opts.PIDFile)
}

// applyConfig consumes the *Config value; it does not propagate any field to
// the file-write sink.  This function is the terminal node for the --config taint.
func applyConfig(cfg *Config) {
	_ = cfg.ListenAddr
	_ = cfg.LogLevel
}

// writePIDFile is the dangerous function.  The filename argument is derived
// directly from opts.PIDFile (--pidfile), which is attacker-controlled.
//
// SINK: os.WriteFile(filename, …)
// Attacker impact: arbitrary file write to any path the process can reach.
func writePIDFile(filename string) error {
	pid := []byte(fmt.Sprintf("%d\n", os.Getpid()))
	// os.WriteFile is the taint sink.  filename == opts.PIDFile == attacker value.
	return os.WriteFile(filename, pid, 0644)
}

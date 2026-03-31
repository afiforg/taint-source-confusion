// cmd/pidfile reproduces Threat 2 — PID-file path injection.
//
// The taint-engine confusion point is here: two string flags are declared on the
// same FlagSet before either is parsed.  A naive engine sees both as live taint
// sources and selects the wrong one ("config") because it appears first.
//
// Actual data flow to the sink:
//   --pidfile  →  opts.PIDFile  →  daemon.Run  →  writePIDFile  →  os.WriteFile
//
// Dead-end flow (never reaches the sink):
//   --config   →  opts.ConfigFile  →  daemon.Run  →  loadConfig  →  json.Unmarshal
//
// Usage:
//   go run ./cmd/pidfile --config ./testdata/config.json --pidfile /tmp/demo.pid
package main

import (
	"flag"
	"fmt"
	"os"
	"taint-source-confusion/internal/daemon"
)

func main() {
	fl := flag.NewFlagSet("run", flag.ExitOnError)

	// WRONG source (first declared) — selected by the buggy taint engine.
	// Value flows only into config parsing; it never reaches os.WriteFile.
	configFlag := fl.String("config", "", "Configuration file (JSON)")

	// CORRECT source — the one that actually reaches os.WriteFile.
	// An attacker supplying --pidfile=../../etc/cron.d/evil achieves an
	// arbitrary file write.
	pidfileFlag := fl.String("pidfile", "", "Path to PID file")

	if err := fl.Parse(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "flag error: %v\n", err)
		os.Exit(1)
	}

	opts := daemon.Options{
		ConfigFile: *configFlag,  // dead end for the write sink
		PIDFile:    *pidfileFlag, // genuine taint source
	}

	if err := daemon.Run(opts); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

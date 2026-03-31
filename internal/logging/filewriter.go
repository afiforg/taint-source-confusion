// Package logging simulates Threat 3 — log-file path injection.
//
// Taint-engine confusion
// ─────────────────────────────────────────────────────────────────────────────
// FileWriter has two fields that are both passed to the same os.OpenFile call:
//
//	type FileWriter struct {
//	    Filename string      // ← CORRECT source: becomes the 'name' argument
//	    Mode     fs.FileMode // ← WRONG source picked by taint engine
//	}
//
//	os.OpenFile(fw.Filename, flags, fw.Mode)
//	                ↑                  ↑
//	         path argument       perm argument
//
// A naive engine finds two fields in scope at the sink and selects fw.Mode —
// possibly because of struct-field ordering assumptions or because the perm
// argument assignment is textually closer to the call.  In reality:
//
//   • fw.Mode controls file permissions (chmod-like), not the path.
//     Controlling Mode lets an attacker widen/narrow permissions on an
//     already-fixed path — a different (weaker) primitive.
//
//   • fw.Filename controls WHERE the file is created/written.
//     An attacker supplying Filename="../../../etc/cron.d/evil" achieves an
//     arbitrary file write — the actual high-severity scenario.
//
// Dangerous sink: os.OpenFile(fw.Filename, …) inside Open.
package logging

import (
	"io/fs"
	"os"
)

// FileWriter describes a rotating file log destination.
// Both fields are populated from the same HTTP request (see cmd/logfile/main.go),
// which is what puts them in scope together when a taint engine inspects the
// os.OpenFile call site.
type FileWriter struct {
	// Filename is the path at which the log file is created or appended.
	// This is the genuine taint source: it flows directly to the 'name'
	// argument of os.OpenFile and determines the write destination.
	Filename string

	// Mode is the Unix permission bits applied when creating the file.
	// This flows to the 'perm' argument of os.OpenFile — it does NOT
	// control the path.  Manipulating Mode changes permissions, not location.
	Mode fs.FileMode
}

// Open creates or opens the log file described by fw.
//
// SINK: os.OpenFile(fw.Filename, …)
//
// The call passes BOTH fw.Filename and fw.Mode to the same function.
// A taint engine that does not track which argument reaches the dangerous
// parameter (name vs perm) will misidentify fw.Mode as the taint source.
func (fw *FileWriter) Open() (*os.File, error) {
	// fw.Filename → name argument → determines where the file is created.
	// fw.Mode     → perm argument → determines permissions, not path.
	return os.OpenFile(fw.Filename, os.O_CREATE|os.O_WRONLY|os.O_APPEND, fw.Mode)
}

// Write opens the log file, appends data, and closes it.
func (fw *FileWriter) Write(data []byte) error {
	f, err := fw.Open()
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(data)
	return err
}

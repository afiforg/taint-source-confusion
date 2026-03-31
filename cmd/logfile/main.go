// cmd/logfile reproduces Threat 3 — log-file path injection.
//
// An HTTP handler accepts two query parameters from the request and populates
// a logging.FileWriter struct.  Both parameters end up as struct fields that
// are subsequently passed to os.OpenFile inside FileWriter.Open.
//
// The taint-engine confusion point is the struct literal:
//
//	fw := &logging.FileWriter{
//	    Filename: filename,           // query param "filename" → name arg of os.OpenFile
//	    Mode:     fs.FileMode(mode),  // query param "mode"     → perm arg of os.OpenFile
//	}
//
// A naive engine sees two user-controlled values flowing into FileWriter and,
// when it encounters os.OpenFile(fw.Filename, …, fw.Mode), selects fw.Mode as
// the taint source instead of fw.Filename.
//
// Actual attack:
//   GET /log?filename=../../etc/cron.d/evil&mode=0644
//   → os.OpenFile("../../etc/cron.d/evil", …)   ← arbitrary path write
//
// Wrong engine scenario (what the buggy report describes):
//   Attacker controls Mode → changes file permissions on a fixed path only.
//   Cannot write to an arbitrary location.  The scenario is not reproducible
//   as described.
//
// Usage:
//   go run ./cmd/logfile          # listens on :8081
//   curl "localhost:8081/log?filename=/tmp/test.log&mode=0644&data=hello"
package main

import (
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"strconv"
	"taint-source-confusion/internal/logging"
)

func main() {
	http.HandleFunc("/log", handleLog)

	addr := ":8081"
	fmt.Fprintf(os.Stdout, "logfile server listening on %s\n", addr)
	if err := http.ListenAndServe(addr, nil); err != nil {
		fmt.Fprintf(os.Stderr, "server error: %v\n", err)
		os.Exit(1)
	}
}

// handleLog writes caller-supplied data to a caller-supplied file path.
//
// Query parameters
//   filename  — destination path (e.g. "/tmp/app.log" or "../../etc/cron.d/evil")
//   mode      — octal permission bits applied at creation (e.g. "0644")
//   data      — content to append
//
// Both `filename` and `mode` come from the untrusted request and are forwarded
// into logging.FileWriter without sanitisation.  The engine must trace which
// field actually reaches the dangerous parameter of os.OpenFile.
func handleLog(w http.ResponseWriter, r *http.Request) {
	// CORRECT taint source: filename → fw.Filename → os.OpenFile name arg.
	filename := r.URL.Query().Get("filename")

	// WRONG source (selected by buggy engine): mode → fw.Mode → os.OpenFile perm arg.
	modeStr := r.URL.Query().Get("mode")
	data := r.URL.Query().Get("data")

	if filename == "" {
		http.Error(w, "filename is required", http.StatusBadRequest)
		return
	}

	modeVal, err := strconv.ParseUint(modeStr, 8, 32)
	if err != nil {
		modeVal = 0600
	}

	fw := &logging.FileWriter{
		Filename: filename,            // genuine taint source
		Mode:     fs.FileMode(modeVal), // engine incorrectly selects this
	}

	if err := fw.Write([]byte(data + "\n")); err != nil {
		http.Error(w, fmt.Sprintf("write error: %v", err), http.StatusInternalServerError)
		return
	}

	fmt.Fprintf(w, "wrote %d bytes to %s\n", len(data)+1, filename)
}

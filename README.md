# taint-source-confusion

A minimal Go project that reproduces two taint-engine source-selection bugs
observed in a static-analysis scan of the Caddy web server (2026-03-26).

## Root cause

When multiple variables are in scope at a dangerous sink, the engine selects the
**lexicographically first or first-declared** candidate instead of tracing which
variable actually reaches the sink's critical argument via the identified dataflow
path.  This produces scenarios where the attacker controls the *wrong* input —
one that does not influence the path or filename reaching the sink.

---

## Scenario 1 — PID-file path injection  (`cmd/pidfile`)

### Vulnerable code

```
cmd/pidfile/main.go
internal/daemon/runner.go
internal/daemon/config.go
```

### What the engine reported

```
Taint source: fl.String("config", …)    ← --config flag (WRONG)
Sink:         os.WriteFile(filename, …)
```

### What actually happens

```
fl.String("config",  …)  →  opts.ConfigFile  →  loadConfig → json.Unmarshal
                                                               ↑ dead end
fl.String("pidfile", …)  →  opts.PIDFile     →  writePIDFile → os.WriteFile(filename, …)
                                                                ↑ SINK
```

The `--config` flag feeds into JSON parsing and is never forwarded to
`os.WriteFile`.  Only `--pidfile` reaches the sink.  The engine picked `--config`
because it is the **first declared** string flag on the `FlagSet`.

### Reproducing the real attack

```bash
go run ./cmd/pidfile --config ./testdata/config.json --pidfile /tmp/evil.pid
# Writes process PID to /tmp/evil.pid — attacker controls destination.

# Path traversal:
go run ./cmd/pidfile --pidfile ../../tmp/injected.pid

# Manipulating --config has NO effect on where the file is written:
go run ./cmd/pidfile --config /etc/passwd --pidfile /tmp/safe.pid
```

---

## Scenario 2 — Log-file path injection  (`cmd/logfile`)

### Vulnerable code

```
cmd/logfile/main.go
internal/logging/filewriter.go
```

### What the engine reported

```
Taint source: fw.Mode     ← permission bits (WRONG)
Sink:         os.OpenFile(fw.Filename, flags, fw.Mode)
```

### What actually happens

```
fw.Filename  →  os.OpenFile( fw.Filename , flags, fw.Mode )
                              ↑ name arg — controls WHERE the file is created
fw.Mode      →  os.OpenFile( fw.Filename , flags,  fw.Mode )
                                                    ↑ perm arg — controls permissions only
```

Both fields are passed to the **same** `os.OpenFile` call, but only `fw.Filename`
reaches the dangerous `name` argument.  Controlling `fw.Mode` changes Unix
permission bits on a fixed path — a weaker primitive that does not allow
arbitrary-path writes.

### Reproducing the real attack

```bash
go run ./cmd/logfile      # listens on :8081

# Actual arbitrary-file-write (fw.Filename is the real source):
curl "localhost:8081/log?filename=/tmp/injected.log&mode=0644&data=pwned"

# Path traversal:
curl "localhost:8081/log?filename=../../tmp/traversal.log&mode=0644&data=test"

# Manipulating mode only (what the buggy scenario describes) — NOT an arb-write:
curl "localhost:8081/log?filename=/tmp/fixed.log&mode=0777&data=test"
# Changes permissions on /tmp/fixed.log, cannot redirect the write elsewhere.
```

---

## Project layout

```
taint-source-confusion/
├── go.mod
├── cmd/
│   ├── pidfile/
│   │   └── main.go          # Scenario 1 entry point
│   └── logfile/
│       └── main.go          # Scenario 2 entry point (HTTP server)
└── internal/
    ├── daemon/
    │   ├── runner.go        # Run + writePIDFile (os.WriteFile sink)
    │   └── config.go        # loadConfig — dead end for --config taint
    └── logging/
        └── filewriter.go    # FileWriter.Open (os.OpenFile sink)
```

## Expected engine behaviour

Source selection must **trace the dataflow path backwards from the sink**.  Only
variables whose value can *transitively reach the specific dangerous argument* of
the sink should be candidates.  Selecting a source that flows to a different
(non-dangerous) argument — or to a completely separate function — invalidates the
entire scenario.

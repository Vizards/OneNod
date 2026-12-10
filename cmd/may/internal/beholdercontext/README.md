# Managed Beholder context aliases

The immutable `may` release contains two managed, observation-only entrypoints:
`beholder-e1-context` supervises `beholder-e1-pretool-hook`. An attended managed
installer creates exact copies of the verified release binary at these basenames.
They return before normal requester initialization or pending-outcome delivery.
The existing SSH shim uses the same release-owned basename-dispatch mechanism.

The supervisor executes the fixed sibling worker, forwards stdin directly, discards
worker output and stops it after three seconds. Worker failures never become
policy decisions. Managed configuration must also normalize the outer shell
status and output, including failures before the Go entrypoint starts:

```toml
command = "'/Library/Application Support/Beholder/codex-hooks/beholder-e1-context' --core-socket '/Library/Application Support/Beholder/run/core.sock' >/dev/null 2>&1 || :; printf '{}\\n'; exit 0"
timeout = 5
```

Use this command for `UserPromptSubmit` and supported `PreToolUse` events. The
worker only relays event observations. The Core still verifies the exact
root-controlled worker path and digest, Codex process ancestry, and session,
prompt, turn and tool binding. Missing evidence leaves OneNod human approval in
place and cannot authorize a credential operation.

`scripts/release/verify-binary-version.mjs` runs the packaged binary acceptance
suite on both native macOS release runners. It copies the actual signed `may`
to both basenames and verifies identity, exact event delivery, status 2, crash,
deadline, malformed output, missing components and open stdin. A locally built
candidate is not installable: administrators must use the published immutable
GitHub Release after provenance and digest validation.

Managed activation belongs last in an attended installer, after verifying the
installed bytes and Core worker pin. Keep an independent disable path and restore
the prior disabled state if installation or startup fails. Private deployment
configuration, transcripts, authority keys and observations do not belong in a
release artifact.

## Cross-harness observation prototype (macOS)

The worker accepts a native event on stdin. The default adapter is `codex`.
`--harness agy` selects the Antigravity adapter for both CLI and ACP. Hosts
that preserve Antigravity workspace hooks can use the same configuration. The
event sent to the fixture contains the harness, lifecycle phase, session ID
and optional tool-call ID. Managed Codex evidence still goes through the
existing transcript, process and Core checks.

With a private directory in a disposable workspace, build the two binaries
from the repository root and run the receiver in a separate terminal:

```sh
go -C cmd/may build -o "$fixture/beholder-e1-pretool-hook" .
go -C cmd/beholder-core build -o "$fixture/e1-beholder-core" .
"$fixture/e1-beholder-core" --mode harness-serve --socket "$fixture/core.sock" \
  --probe-worker "$fixture/beholder-e1-pretool-hook" \
  --probe-runtime "agy=$standalone_agy" --probe-runtime "agy=$bundled_agy"
```

Set `fixture` to an existing absolute directory with mode 0700. Set the
runtime variables to the actual executable paths. Add `--probe-runtime
"codex=$codex_runtime"` to observe Codex on the same socket. The receiver
resolves symlinks at startup. Refresh its runtime registrations if an update
changes the executable path.

For an agy workspace, put the following group in `.agents/hooks.json`.
Replace `/path/to/fixture` with the shell-quoted absolute paths as needed.
Both the direct CLI and the Lody project must open that workspace and load
its hooks. The native pre-tool reply delegates the command to agy's ordinary
permission checks.

```json
{
  "onenod-probe": {
    "PreToolUse": [{
      "matcher": "run_command",
      "hooks": [{"type": "command", "command": "'/path/to/fixture/beholder-e1-pretool-hook' --harness agy --probe-socket '/path/to/fixture/core.sock'", "timeout": 5}]
    }],
    "PostToolUse": [{
      "matcher": "run_command",
      "hooks": [{"type": "command", "command": "'/path/to/fixture/beholder-e1-pretool-hook' --harness agy --probe-socket '/path/to/fixture/core.sock'", "timeout": 5}]
    }]
  }
}
```

From each session's shell tool, run `e1-beholder-core --mode harness-probe
--socket /path/to/fixture/core.sock` using the built binary. The request takes
no source-session argument. The receiver finds the nearest registered runtime
in the Unix peer's kernel ancestry, checks its PID and start time, then looks
for an open tool in that session. A match reports the session and runtime
references. It establishes session-level correlation only. Active observations
expire after five minutes. A second session observed on one live runtime
makes it ambiguous for its remaining lifetime. Missing observations and
unreachable sockets give an unresolved result. Check `accepted` and
`error_code` in the JSON response.

This receiver has a dedicated fixture socket and no credential, signing,
Gatekeeper or Gateway operations. Production agy approval would require a
separately verified source of user intent and a protected binding to the
operation. To end a run, stop the receiver and remove the disposable hooks.

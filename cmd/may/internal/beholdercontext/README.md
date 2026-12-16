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

An existing managed Codex installation uses its current hook registrations
and command line when upgraded. The worker selects the `codex` adapter by
default inside the existing process. A fresh Codex installation uses the
[managed configuration](managed.example.toml).

The worker accepts a native event on stdin.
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

This receiver only tests attribution. Stop the receiver and remove the
disposable hooks after a run.

## Managed approval evidence for agy requests

Both Antigravity entry points use the same adapter. It takes the complete
`lastUserInput` received by the native harness, including text supplied by
its host. The harness adapters decode native events into a session, lifecycle
phase, user message and tool context. Core obtains the pending operation
separately from the requester. These observations feed the existing Gatekeeper
policy, Core signature and Gateway verification.

To opt in on macOS, configure Core's existing `serve` mode with
`--agy-session-root` pointing to the native brain directory. A session can
submit evidence for model review with this setting alone. For production
signing, Core's existing runtime check uses an optional
`--agy-runtime <absolute-directory-or-executable>` (or legacy
`<CDHash>=<absolute-executable-path>`) per approved installation root or build.
Without an explicit `CDHash`, Core verifies the live process's Apple-generic
Google Developer ID signature (`EQHXZ8M8AV`, identifier `cli`) and path prefix
so minor `agy` updates do not require re-pinning Core.

Configure the native `SessionStart`, `PreInvocation`, `PreToolUse`,
`PostToolUse` and `Stop` hooks. All invoke the exact managed worker directly:

```sh
'/absolute/path/to/beholder-e1-pretool-hook' --harness agy --core-socket '/absolute/path/to/core.sock'
```

Use the native `*` matcher for both tool hooks so earlier calls and their
results carry their native IDs. Only `run_command` opens a request window. The remaining
events use command hooks without a matcher. The worker has to run as a
direct child of the runtime. On the managed path it relays private
evidence to Core. Keep its native hook response on stdout.

Core checks the native user turn and shell command against the session's
`transcript_full.jsonl`, then binds the direct requester through kernel
process ancestry. Core matches the planner’s tool name and arguments to each native hook’s
execution step and call ID. A planner batch may contain one `run_command`
if the other execution steps have matching, completed hook receipts before
its command window opens. Multiple planned shell calls or incomplete sibling
receipts keep the request on the human approval path. The model can retrieve visible user and
assistant messages, completed tool exchanges and the pending shell call. Signed permits bind the requester and
the digest of the exact outbound operation. Missing observations, concurrent
tool ambiguity, a changed transcript prefix, or an ended execution during
review preserve interactive approval. A protected `PreInvocation` can resume observation of a running agy
session at a corroborated user turn. The reviewer can search forward
from that turn, including completed calls and their results by ID. The
snapshot marks partial coverage. Core checks the observed transcript bytes
against the bound prefix and streams large normalized snapshots to Gatekeeper.

Direct requests, Git commit signing, and SSH authentication use these same
harness hooks for both agy and Claude Code. The local Agent identifies its
connected system OpenSSH client from the macOS socket. Core checks the
client and its ancestry and selects the active tool under that runtime.
SSH authentication requires the verified remote user and host-key binding.
Existing managed hook registrations cover both additional operations.

## Managed approval evidence for Claude Code requests

Standalone Claude Code and an embedded Claude Code process use the same
`--harness claude` worker. On macOS, set `--claude-session-root` to the
absolute Claude projects directory (normally `~/.claude/projects` expanded
for the requester). This enables model review. For production signing,
`--claude-runtime <absolute-directory-or-executable>` (or legacy
`<CDHash>=<absolute-executable-path>`) identifies each approved installation
root or build. Core checks its live Apple-generic Anthropic Developer ID
signature (`Q6L2SF6YDW`, identifier `com.anthropic.claude-code`), and enforces
an exact `CDHash` only when explicitly specified. A host can bundle its own copy
or use the standalone executable. Both must load the native hooks.

In the Claude settings loaded for the session, register command hooks for
`SessionStart`, `UserPromptSubmit`, `Stop`, `StopFailure`, `PreCompact`
and `SessionEnd`. Register `PreToolUse`, `PostToolUse` and
`PostToolUseFailure` with the `Bash` matcher. Each invokes the same worker
directly and reads its JSON response on stdout.

```sh
'/absolute/path/to/beholder-e1-pretool-hook' --harness claude --core-socket '/absolute/path/to/core.sock'
```

The worker replies with `{}` so Claude applies its native permission rules.
The metadata-only fixture accepts `--probe-runtime "claude=$claude_runtime"`
and the same hook configuration with `--probe-socket`.

For fresh sessions, Core records the exact prompt ID and text from each
`UserPromptSubmit`. Before admitting a direct request under Bash, it checks
those receipts in order against user rows in the hook's session transcript,
then binds the open native call to a live execution under that runtime.
Core scans up to 64 MiB of JSONL, keeps the links through attachment rows,
and limits the visible projection and normalized approval history to 16 MiB. The original file and
its byte prefix are verified again at request admission and before signing.
Gatekeeper can retrieve the submissions, assistant replies, and native
`tool_use` and `tool_result` blocks by exact `tool_use_id`. The pending
call comes from `PreToolUse` because Claude can write its assistant tool
record after the command starts.
Overlapping tools, missing submissions, resumed sessions and compaction
leave direct requests on the interactive approval path.

## Native DSH sessions

Load [the DSH Cordis adapter](../../../../adapters/dsh/onenod.mjs) in the
active DSH composition. Use the same entry for a standalone profile and the
DSH agent preset selected by an ACP host, including Lody.

```yaml
- name: /absolute/path/to/adapters/dsh/onenod.mjs
  config:
    worker: /absolute/path/to/beholder-e1-pretool-hook
    socket: /absolute/path/to/core.sock
```

At shell invocation the adapter captures the visible user and assistant
messages and the native tool arguments and results from the owning agent’s
ordered session events. Each result retains its native call ID. Core identifies the worker's parent and the requester's ancestry
by PID and start time. Evidence includes the native session, turn and tool
call and the independent credential operation. A shared runtime with
conflicting session IDs, overlapping shell calls or a missing receipt
requires human review. The host's original input method is unknown.

Core can send this evidence to Gatekeeper without registering a DSH
executable or signing its JavaScript entry point. In production, a positive
model decision based only on harness-reported messages leaves the credential
request pending. Isolated tests can exercise Gateway admission with a
disposable authority and fictitious items.

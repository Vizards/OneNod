# Security Policy

## Supported versions

Only the latest published Release is supported. Development commits on `main`
are not supported distributions. `v0.x` releases are a Public Preview; review
the security model and complete an isolated deployment before placing real
credentials in the `Agent` Vault.

## Reporting a vulnerability

Use [GitHub private vulnerability reporting](https://github.com/Vizards/OneNod/security/advisories/new).
Do not open a public issue containing exploit details, credentials, private
endpoints, personal data, or secret values.

If a report involves a credential that may be valid, revoke or rotate the
credential with its provider before sending diagnostic information. Reports
should include the affected commit, component, impact, reproduction steps, and
a proposed mitigation when available. Never include production secret values.

## Security boundary

The source code is public and is not a security boundary. A secure deployment
depends on an independently scoped 1Password Service Account, protected runtime
secrets, Passkey approval, a dedicated Cloudflare account, reviewed artifacts,
and production deployment authority unavailable to Agents. Anyone able to
deploy the Gateway or Executor is part of the trusted computing base.

### Executor location changes

The optional US Executor location creates a new, independent Durable Object;
it does not move or copy the original object's write journal. Before selecting
it, the operator must stop remote item mutations and reconcile pending,
executing, and unknown writes. The old journal remains on the original object,
but its write identities are not replay fences on the new object. Once new
writes have occurred, returning to the original object requires reconciling
both journals. The operator receipt records the chosen location for later
updates; an ordinary update must not silently change it. The updater does not
automatically roll back across this journal boundary if a migration fails.

### Optional manual local fallback

After configuring the local 1Password integration, a person can explicitly
enable manual local fallback on a requester Mac. New catalog, credential-read,
and SSH/Git signature operations then use the configured local 1Password account
and `Agent` Vault before contacting the Gateway. Manual mode is bound to the
selected Gateway Origin and local requester identity. This is a different trust path:
Gateway Lock mode, requester revocation, PWA/Beholder approval, and Gateway
Activity do not cover those local operations. Item mutations are unavailable
while this mode is active. Enabling it does not replay a previously submitted
remote operation; reconcile unknown prior outcomes before manually retrying.

1Password authorizes Desktop SDK access at account scope, and its SSH Agent
can remember authorization according to the user's settings. The OneNod adapter
constrains its reads to the configured Vault and requested item, fields, and
version; local signing verifies the requested public key and signature. A new
1Password prompt is not guaranteed for each operation.

Manual mode persists until disabled. Its non-secret per-user state is stored in
a private user-owned file. This is an operational switch, not an independent
security boundary against another process running as the same macOS user; such
a process can alter the file or invoke the CLI. Local 1Password authorization
remains the protection on this path. Older releases do not understand the mode
file and therefore use their normal Gateway behavior after a rollback.

### One-time Mac checks

`may system-auth check` exercises the approval channel without requesting a
Vault item, command, account password, or administrator rights. Each check
requires a fresh Passkey decision for a verified calling application. The check
uses neither the Executor nor local fallback.

The macOS CLI generates a temporary Secure Enclave P-256 key with
device-only, when-unlocked access. It monitors console ownership and checks
the caller again before using the challenge. The Gateway seals 32 random
bytes to the request key using P-256 ECDH, HKDF-SHA256 and AES-256-GCM. The
authenticated context includes the protocol version, request ID, requester
ID, canonical request digest and sender key. The client returns an HMAC of
that context under the random challenge. It has no interface for returning
decrypted data.

The signed requester and its polling capability can claim the encrypted
challenge once. The Gateway records success only after checking the receipt
within the original approval window. If a claim may have reached the client,
a timeout, Gateway lock or requester revocation leaves the outcome unknown.
A late receipt cannot restore the request.

This verifies possession of the key for **one check**. The Gateway cannot
independently attest how a requester created its key. A successful check
does not authenticate the macOS user, prove permission to use a persistent
key, approve another application's prompt or authorize a subsequent action.
Never interpret it as an authentication token.

### macOS system authentication and `sudo` (`system.auth`)

`may system-auth` supports interactive, one-time Passkey approvals for macOS
`LocalAuthentication` dialogs (`macos.dialog`) and `sudo` (`macos.sudo`)
without exposing the Mac login password to Agents, the Gateway, or the
Executor:

- Each enrolled Mac holds its own non-exportable Secure Enclave P-256 key
  (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`), persisted as an opaque
  hardware key token in the login Keychain with an ACL restricted strictly to
  the signed `OneNodSystemAuth.app` helper. Keys remain unusable before the
  first login after boot, while allowing Passkey-approved `macos.sudo` to unseal
  on a logged-in locked console session (`macos.dialog` continues to fail fast
  whenever the screen is locked).
- The 1Password `Agent` Vault stores only the device-sealed ciphertext envelope
  (`onenod-system-auth-v1`) authenticated against the requester device ID,
  hardware UUID, local UID/username, and key fingerprint. Other Macs, Agents,
  the Gateway, and the Executor cannot decrypt it.
- Every `system.auth` request requires a fresh interactive Passkey decision;
  Beholder automated authority and manual local fallback are disabled for this
  action. The Gateway keeps the request in `executing` after releasing the
  ciphertext once and transitions to `consumed` or `error` only upon a
  matching local receipt within the 30-second execution window; missing
  receipts, Gateway lock, or requester revocation leave the outcome
  `unknown` without automatic retry.
- `OneNodSystemAuth.app` re-verifies active local console session state (and
  unlocked screen + exact Apple-signed AX dialog liveness for `macos.dialog`,
  or `/usr/bin/sudo` ancestor + pipe + logged-in console session for
  `macos.sudo`, which permits unattended locked-screen execution after fresh
  Passkey approval) immediately before decrypting in memory, writes directly to
  the `AXSecureTextField` (never the clipboard) or `sudo` Askpass pipe, and
  zeroes memory immediately.
- OneNod-approved browser confirmations (`browser.action`, invoked via
  `form-fill click` and `may system-auth browser-approve`) reuse the same
  interactive Passkey approval and receipt lifecycle without accessing the
  `Agent` Vault or Executor. The Chrome extension—not the calling agent—reads
  the real `http:`/`https:` origin, path, document title, standard OAuth query
  parameters, visible summary, and button label during preparation, rejects
  `input[type=password]` for `--input`, re-verifies the exact tab, document,
  URL, and locked DOM controls immediately before clicking, and reports the
  execution receipt back to the Gateway.

### Optional Beholder authority

When a deployment explicitly enables `BEHOLDER_AUTHORITY_MODE=dogfood-v1`, a
root-controlled Beholder Core may authorize a requester operation without a
Passkey decision. The Core signs a short-lived authorization bound to the
requester device, evidence identity, and SHA-256 of the exact canonical request
body. The Gateway independently verifies the configured Ed25519 public key and
consumes each evidence identity once. A missing, expired, replayed, malformed,
or mismatched authorization creates an ordinary pending request for human
review; it never grants access.

The synchronous thinking-disabled decision is the only model result eligible
for this authority. Setting the
mode to `human-only` disables model authority and preserves the Passkey approval
path. The root Core key and the Gateway deployment configuration are therefore
part of the trusted computing base whenever this optional mode is enabled.

Requester-reported Beholder diagnostics describe fallback stages and correlate
a local trace with a OneNod request. They are optional display metadata, never
authorization evidence. A diagnostic cannot create a Core binding, substitute
for its signature, or change the Gateway's human approval requirements.

The separate Beholder Worker implementation changes the model and data boundary.
In its Worker mode, the Mac takes a frozen local context snapshot and serves
only the read-only pages requested by the model; model calls run in the Worker.
The Gateway authenticates the requester's signed digest and length before
accepting context, verifies the exact received bytes, and reaches the Worker
through a private service binding. The Worker, its provider configuration,
secrets, and anyone who can deploy it become trusted for model decisions and
the task context delivered to the model. The provider also receives that
context. An attended deployment must confirm this expanded trust and disclosure
boundary before the mode is enabled. The local context service accepts its
Gateway origin and exact `may` executable identity only from a fixed root-owned
configuration; user-controlled command arguments cannot select them.

Worker review events, including requested context, provider responses and any
reasoning the provider supplies, are encrypted with a deployment secret in
Durable Object storage. A seven-day alarm is scheduled for deletion. A signed-in
human with access to the corresponding OneNod request can read its review;
viewing does not require a second Passkey ceremony. Loss or rotation of the
trace key makes existing traces unreadable, and provider-internal reasoning that
was not returned cannot be shown. Storage, response, round and time limits may
leave an incomplete review and cause the request to require human approval.
The existing local-provider mode remains a separate configuration; adding the
Worker source does not by itself enable or deploy Worker mode.

The optional Beholder runtime is distributed inside the authenticated native archive;
the ordinary requester update does not install or enable its root service.
Enabling it requires a separate attended installation and a root-controlled
deployment confirmation. Its dogfooding limitations are explicit:

- Tool attribution combines kernel process lifetime with eligible Hook
  observations. The host does not provide a trusted call-to-spawn event, and
  same-user session data is not an independent authority. Since v32 each live
  execution retains its own immutable set of time-compatible observations from
  the same task, runtime and active transcript. Several observations may match
  one process, and one observation may match several processes. The model sees
  all candidates with the causal tool explicitly unresolved; candidate count
  alone does not prevent model review. An unrelated concurrent operation may
  therefore enter this captured context, and a model can confuse its relevance.
  This is a deliberate dogfooding concession, not proof of a call-to-spawn
  mapping. Existing process bindings cannot switch tasks; runtime/transcript
  identity conflicts and request replay still prevent authority.
- The opt-in agy adapter treats the full user message received by the native
  harness as intent evidence. A host that edits that message can influence
  the decision. Core checks the process lifetime, explicit turn and shell
  tool for standalone and embedded agy. Core verifies the vendor code signature
  and signing identifier under the configured runtime path or directory prefix
  (accepting updated signed releases without re-pinning), and enforces an exact
  build `CDHash` pin when explicitly configured. It freezes
  visible messages and native tool calls and results at the shell invocation.
  Raw JSONL size does not gate review. A protected prompt hook can start
  observation mid-session at a corroborated user turn. Earlier unobserved
  rows are excluded, and the reviewer receives a coverage notice. Core
  checks the observed file prefix again before issuing a permit.
  If agy moves a command to the background during review, Core can finish
  the pending request after matching the running task to the same native
  session and execution step and rechecking the live process ancestry.
  A normal turn end also requires a final assistant reply with no tool
  calls. Later operations require their own admission and authorization.
  A shared runtime serving multiple session IDs is ineligible. Native hooks
  and same-user files still have the call-to-spawn limitations above. The
  model can return an incorrect decision or an invalid response. Interactive
  approval handles missing evidence and invalid responses.
- The opt-in Claude Code adapter uses the same trust boundary for the CLI
  and hosts that run a signed Claude executable. Core verifies the vendor code
  signature and signing identifier under the configured runtime path or
  directory prefix (enforcing an exact `CDHash` pin when explicitly specified)
  and pairs each native user submission with the matching primary transcript
  message. Intent includes the full text Claude received from the host.
  A protected Bash hook supplies the pending tool ID and arguments. The
  model can retrieve visible assistant replies and completed tool exchanges
  from the same primary transcript, indexed by Claude tool-use ID. The
  adapter omits attachments and hidden reasoning. A missing receipt,
  an unsupported user content block, compacted history or ambiguous execution
  sends the request to interactive approval. The same-user file and
  call-to-spawn limitations also apply here.
- For Git commit signing and SSH authentication under agy or Claude Code,
  the pinned OneNod Agent supplies the kernel audit token of its connected
  OpenSSH client. Core verifies the live system `ssh-keygen` or `ssh`,
  locates its execution under the observed harness and binds the decision
  to the exact outgoing request digest. SSH authentication also requires
  a verified session binding to the host key and remote user. Missing or
  ambiguous bindings keep the ordinary interactive approval path.
- The native DSH adapter observes fresh-session text tagged as user input by
  DSH, plus the visible conversation and tool exchanges in that agent’s
  session at the pending shell invocation. OneNod cannot identify the person
  or program that submitted the message to the host. Core binds observations
  to the managed worker's immediate parent and the independently observed
  request process. Gatekeeper can evaluate an unregistered or unsigned
  runtime. A model allow based solely on these self-reported observations
  requires human confirmation for production credential release. The public
  fixture service cannot configure a signing authority.
- Working directory, command keywords and history length do not independently
  decide user authorization. The model receives source-labelled context and
  declared coverage gaps, including different task and execution directories.
- In v33 the model initially receives only the pending operation. It chooses
  original context through six read-only tools over one immutable request-time
  snapshot; no history is prefetched or summarized. Tools cannot open a new
  path, query another task or execute a command. Cursors bind the request and
  snapshot; each tool call has independent query state.
  The model may nevertheless miss a human constraint, choose poor search terms,
  misread provenance or stop prematurely. Complete history delivery is not
  guaranteed, and messages appended after admission are outside this snapshot.
  Tool/runtime records can now reach the model when it requests them, including
  injected text or incidental sensitive data in that history.
- Primary retrieval has bounded time, rounds, query pages and message sizes.
  R17 streams the admitted prefix to private disk and indexes record metadata;
  transcript byte size alone no longer blocks model review. Search and paging
  use bounded buffers, and concurrent requests have separate frozen sources.
  Original snapshots remain durably stored; temporary derived files live until
  the decision completes. Total disk use and indexing time still grow with
  history, and same-user files are not an independent authority. Exceeding
  these bounds or receiving malformed provider output retains PWA approval.
  Each DeepSeek approval runs a single thinking-disabled decision.
  Per-round evidence and replay expose retrieval
  behavior but cannot prove that a model decision is correct.
- The provider's response `model` field is audit metadata and does not decide
  whether a result is accepted. It may differ from the configured request alias
  or be absent. Model selection relies on the configured endpoint, request and
  provider routing; a response label is not an independent identity attestation.
  The original provider response remains in the private evidence bundle.
- R19 pins the production model route to a human-selected HTTPS
  OpenAI-compatible upstream and obtains its dedicated key through OneNod into
  process memory. The provider endpoint and credential reference remain only in
  the machine-local configuration; the binary accepts that exact configuration
  through its compiled digest. The macOS system transport accepts only the
  configured endpoint, without a separate public endpoint allowlist. There is
  no automatic provider fallback. The selected upstream receives the task text
  that the model retrieves, so changing it changes the provider-trust and data-
  disclosure boundary and requires a new confirmed configuration.
- Final citations are diagnostic, not an independent authorization gate. Missing,
  malformed or unread references are recorded and surfaced by the evidence
  viewer without overriding an otherwise valid model decision. A returned page
  proves delivery of that page, not correct interpretation or complete reading.
- Arbitrary task text may contain sensitive information. It is sent to the
  configured model without heuristic credential scanning; protocol-owned
  credentials and signing material remain excluded at their sources.
- A model can misinterpret permission, incomplete context or injected content.
  Only a valid primary result can request an exact, short-lived Core signature;
  ambiguity, capacity limits and verification failures retain human approval.

These concessions are specific to the explicitly enabled dogfooding authority.
Ordinary message delivery remains available when Hook capture fails; capture
failure does not grant access to a requested credential or signature.

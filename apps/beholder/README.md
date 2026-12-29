# Beholder Worker

This package contains the private model-review Worker. The Gateway authenticates
requesters before forwarding model rounds through a service binding. The Mac
retains the immutable context snapshot and returns only read-only pages requested
by the Worker. Its result may request a Core authorization.

The Worker supports two review protocols selected via `BEHOLDER_PROTOCOL`
(default `auto` infers from `BEHOLDER_PROVIDER_URL`):

- **Decisions API** (`openai-decisions`, `gemini-decisions`, or `jev-decisions`):
  deterministically prefetches the request record, full chronological human
  instructions, and recent assistant/tool context in one local pass, then sends
  one Decisions API request scoring four oversight predicates against
  `BEHOLDER_DECISION_THRESHOLD` (`strict` = `0.85`, `balanced` = `0.75`,
  `fast` = `0.60`, or a decimal in `0.50`–`0.99`).
- **Chat Completions** (`chat-completions`): runs an interactive tool-calling
  review loop using `retrieval-policy.txt` and `tools.json`.

The Worker encrypts review events in Durable Object storage with
`BEHOLDER_TRACE_KEY` and schedules deletion after seven days. A human session can
view the primary decision by request. The PWA pairs each tool’s name and
arguments with its returned result by call ID, displays Decision predicate scores
when present, and shows the final reason. Historical comparison traces remain
readable through the authenticated trace API. Context and output limits, an
interrupted request, or an unavailable provider can leave an incomplete trace
and retain human approval.

`wrangler.jsonc` is a development configuration. `BEHOLDER_PROVIDER_URL`,
`BEHOLDER_MODEL`, `BEHOLDER_PROTOCOL`, and `BEHOLDER_DECISION_THRESHOLD` are
placeholders/defaults; `BEHOLDER_PROVIDER_KEY` and the 32-byte base64url
`BEHOLDER_TRACE_KEY` must be supplied as secrets to a disposable local
environment. Do not put credentials or personal endpoints in the checkout.

The verified deployment artifact includes the Worker and its policy. After the
Gateway, Executor, PWA and operator Mac have reached the same Release, an
attended operator can run `may operator beholder enable` to review the provider,
model, protocol, and threshold, enter its key directly in Wrangler, and bind a
private Worker. After enabling, `may operator beholder configure` updates the
provider endpoint, model, protocol, threshold, and optionally rotates
`BEHOLDER_PROVIDER_KEY` in place. `may operator beholder status` reports the
recorded state and `may operator beholder rollback` restores the Gateway version
from before the initial binding without deleting the Worker or its data.
Subsequent `may operator update` operations retain the binding and update the
Worker along with the other components. Unknown remote outcomes require
reconciliation.

The Mac also needs an attended root-controlled local context service. Its
installation must confirm and create the fixed root-owned
`/Library/Application Support/Beholder/config/worker-context.json`, including
the exact trusted `may` path and digest, user home, and Gateway origin.
Gatekeeper does not accept those authority choices from user-controlled flags,
and starts its requester helper without inherited proxy or loader settings.

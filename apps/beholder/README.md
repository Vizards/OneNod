# Beholder Worker

This package contains the private model-review Worker. The Gateway authenticates
requesters before forwarding model rounds through a service binding. The Mac
retains the immutable context snapshot and returns only read-only pages requested
by the Worker. Each new review uses one thinking-disabled decision. Its result may request a
Core authorization.

The Worker encrypts review events in Durable Object storage with
`BEHOLDER_TRACE_KEY` and schedules deletion after seven days. A human session can
view the primary decision by request. The PWA pairs each tool’s name and
arguments with its returned result by call ID and shows the final reason.
Historical comparison traces remain readable through the authenticated trace API. Context
and output limits, an interrupted request, or an unavailable provider can leave
an incomplete trace and retain human approval.

`wrangler.jsonc` is a development configuration. `BEHOLDER_PROVIDER_URL` and
`BEHOLDER_MODEL` are placeholders; `BEHOLDER_PROVIDER_KEY` and the 32-byte
base64url `BEHOLDER_TRACE_KEY` must be supplied as secrets to a disposable local
environment. Do not put credentials or personal endpoints in the checkout.

The verified deployment artifact includes the Worker and its policy. After the
Gateway, Executor, PWA and operator Mac have reached the same Release, an
attended operator can run `may operator beholder enable` to review the provider
and model, enter its key directly in Wrangler, and bind a private Worker. The
operation records its remote state; `may operator beholder status` reports that
state and `may operator beholder rollback` restores the Gateway version from
before the initial binding without deleting the Worker or its data. Subsequent
`may operator update` operations retain the binding and update the Worker along
with the other components. Unknown remote outcomes require reconciliation.

The Mac also needs an attended root-controlled local context service. Its
installation must confirm and create the fixed root-owned
`/Library/Application Support/Beholder/config/worker-context.json`, including
the exact trusted `may` path and digest, user home, and Gateway origin.
Gatekeeper does not accept those authority choices from user-controlled flags,
and starts its requester helper without inherited proxy or loader settings.

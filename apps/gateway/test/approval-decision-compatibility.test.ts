import assert from "node:assert/strict";
import test from "node:test";

import {
  GatewayHttpError,
  readDecisionBody,
  readDecisionVerifyBody,
} from "../src/worker/approval-http.js";

function optionsRequest(authorizationDuration?: "4-hours" | "12-hours"): Request {
  return new Request("https://gateway.example/options", {
    body: JSON.stringify({
      ...(authorizationDuration
        ? { authorization_duration: authorizationDuration }
        : {}),
      decision: "approve",
    }),
    headers: { "content-type": "application/json" },
    method: "POST",
  });
}

function verifyRequest(authorizationDuration?: "4-hours" | "12-hours"): Request {
  return new Request("https://gateway.example/verify", {
    body: JSON.stringify({
      ...(authorizationDuration
        ? { authorization_duration: authorizationDuration }
        : {}),
      challenge_id: "challenge-a",
      decision: "approve",
      response: { id: "credential-a" },
    }),
    headers: { "content-type": "application/json" },
    method: "POST",
  });
}

test("approval options and verify accept one-time decisions without duration", async () => {
  const options = await readDecisionBody(optionsRequest());
  assert.equal(options.decision, "approve");

  const verified = await readDecisionVerifyBody(verifyRequest());
  assert.equal(verified.decision, "approve");
  assert.equal(verified.challenge_id, "challenge-a");
});

test("approval options and verify reject retired authorization_duration fields", async () => {
  await assert.rejects(
    readDecisionBody(optionsRequest("4-hours")),
    (error: unknown) =>
      error instanceof GatewayHttpError &&
      error.code === "request_schema_invalid" &&
      error.status === 400,
  );
  await assert.rejects(
    readDecisionVerifyBody(verifyRequest("4-hours")),
    (error: unknown) =>
      error instanceof GatewayHttpError &&
      error.code === "request_schema_invalid" &&
      error.status === 400,
  );
});

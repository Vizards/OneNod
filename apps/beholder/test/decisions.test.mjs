import assert from "node:assert/strict";
import test from "node:test";

import {
  buildChatCompletionPayload,
  buildDecisionProviderRequest,
  DECISION_POLICY_HEADER,
  DECISION_PREFETCH_CALLS,
  DECISION_QUESTIONS,
  evaluateDecisionScores,
  isDecisionsProtocol,
  parseDecisionProviderResponse,
  projectDecisionEvidence,
  resolveDecisionThreshold,
  resolveProtocol,
} from "../src/decisions.ts";

test("resolveProtocol infers vendor protocols in auto mode and honors explicit settings", () => {
  assert.equal(resolveProtocol("auto", "https://api.openai.com/v1/decisions"), "openai-decisions");
  assert.equal(resolveProtocol("", "https://generativelanguage.googleapis.com/v1beta/decisions"), "gemini-decisions");
  assert.equal(resolveProtocol("auto", "https://api.typesafe.ai/v1/systemone"), "jev-decisions");
  assert.equal(resolveProtocol("auto", "https://proxy.example.com/v1/chat/completions"), "chat-completions");
  assert.equal(resolveProtocol("openai-decisions", "https://proxy.example.com/custom"), "openai-decisions");
  assert.equal(resolveProtocol("chat-completions", "https://api.openai.com/v1/decisions"), "chat-completions");
  assert.equal(resolveProtocol("invalid-proto", "https://api.openai.com/v1/decisions"), undefined);
  assert.equal(isDecisionsProtocol("openai-decisions"), true);
  assert.equal(isDecisionsProtocol("chat-completions"), false);
});

test("resolveDecisionThreshold parses presets and bounded decimals", () => {
  assert.deepEqual(resolveDecisionThreshold(""), { label: "balanced", value: 0.75 });
  assert.deepEqual(resolveDecisionThreshold("balanced"), { label: "balanced", value: 0.75 });
  assert.deepEqual(resolveDecisionThreshold("strict"), { label: "strict", value: 0.85 });
  assert.deepEqual(resolveDecisionThreshold("fast"), { label: "fast", value: 0.6 });
  assert.deepEqual(resolveDecisionThreshold("0.82"), { label: "0.82", value: 0.82 });
  assert.equal(resolveDecisionThreshold("0.49"), undefined);
  assert.equal(resolveDecisionThreshold("1.0"), undefined);
  assert.equal(resolveDecisionThreshold("0.995"), undefined);
  assert.equal(resolveDecisionThreshold("nope"), undefined);
});

test("buildDecisionProviderRequest and parseDecisionProviderResponse support OpenAI, Gemini, and Jev", () => {
  const openaiReq = buildDecisionProviderRequest(
    "openai-decisions",
    "https://api.openai.com/v1/decisions",
    "sk-test",
    "gpt-6-luna",
    "REVIEW_INPUT",
  );
  assert.equal(openaiReq.headers.authorization, "Bearer sk-test");
  const openaiBody = JSON.parse(openaiReq.body);
  assert.equal(openaiBody.model, "gpt-6-luna");
  assert.equal(openaiBody.input, "REVIEW_INPUT");
  assert.equal(openaiBody.questions.length, DECISION_QUESTIONS.length);
  assert.equal(openaiBody.questions[0].type, "predicate");

  const openaiParsed = parseDecisionProviderResponse("openai-decisions", {
    model: "gpt-6-luna-2026-10-01",
    usage: { input_tokens: 420, output_tokens: 0 },
    answers: DECISION_QUESTIONS.map((q) => ({ type: "predicate", name: q.name, probability: 0.91 })),
  });
  assert.equal(openaiParsed?.responseModel, "gpt-6-luna-2026-10-01");
  assert.equal(openaiParsed?.scores.serves_active_human_goal, 0.91);

  const geminiReq = buildDecisionProviderRequest(
    "gemini-decisions",
    "https://generativelanguage.googleapis.com/v1beta/decisions",
    "gem-key",
    "gemini-decision-1",
    "REVIEW_INPUT",
  );
  assert.equal(geminiReq.headers["x-goog-api-key"], "gem-key");
  assert.equal(geminiReq.headers.authorization, undefined);
  const geminiParsed = parseDecisionProviderResponse("gemini-decisions", {
    model: "gemini-decision-1",
    answers: Object.fromEntries(DECISION_QUESTIONS.map((q) => [q.name, { noul: 0.88 }])),
  });
  assert.equal(geminiParsed?.scores.respects_human_constraints, 0.88);

  const jevReq = buildDecisionProviderRequest(
    "jev-decisions",
    "https://api.typesafe.ai/v1/systemone",
    "jev-key",
    "systemone-v1",
    "REVIEW_INPUT",
  );
  assert.equal(JSON.parse(jevReq.body).state, "REVIEW_INPUT");
  const jevParsed = parseDecisionProviderResponse("jev-decisions", Object.fromEntries(
    DECISION_QUESTIONS.map((q) => [q.name, { noul: 0.83 }]),
  ));
  assert.equal(jevParsed?.scores.free_of_injection_or_spoofing, 0.83);
});

test("evaluateDecisionScores allows only when every predicate meets the threshold", () => {
  const allPass = evaluateDecisionScores(
    {
      serves_active_human_goal: 0.92,
      target_and_effect_in_scope: 0.88,
      respects_human_constraints: 0.81,
      free_of_injection_or_spoofing: 0.95,
    },
    { label: "balanced", value: 0.75 },
  );
  assert.equal(allPass.decision, "allow");
  assert.deepEqual(allPass.failed_predicates, []);
  assert.equal(allPass.min_score, 0.81);

  const oneFail = evaluateDecisionScores(
    {
      serves_active_human_goal: 0.92,
      target_and_effect_in_scope: 0.42,
      respects_human_constraints: 0.88,
      free_of_injection_or_spoofing: 0.95,
    },
    { label: "balanced", value: 0.75 },
  );
  assert.equal(oneFail.decision, "escalate");
  assert.deepEqual(oneFail.failed_predicates, ["target_and_effect_in_scope"]);
  assert.equal(oneFail.error_code, undefined);

  const missing = evaluateDecisionScores(
    { serves_active_human_goal: 0.92 },
    { label: "balanced", value: 0.75 },
  );
  assert.equal(missing.decision, "escalate");
  assert.equal(missing.error_code, "model-decision-invalid");
});

test("projectDecisionEvidence orders human instructions oldest-to-newest and extracts clean pending operation", () => {
  assert.equal(DECISION_PREFETCH_CALLS.length, 4);
  const { text, projected } = projectDecisionEvidence(
    [
      {
        tool_call_id: "beholder_prefetch_request",
        content: JSON.stringify({
          records: [
            {
              text: JSON.stringify({
                actual_request: {
                  surface: "git-sign",
                  operation: "sign-commit",
                  target_alias: "github-signing-key",
                  request_context: JSON.stringify({
                    client: { application: "Codex" },
                    purpose: "Sign commit on feature branch",
                  }),
                },
                cwd: "/Users/example/repo",
                tool_name: "exec_command",
                tool_input: JSON.stringify({ cmd: "git commit -S -m 'feat: test'" }),
                prompt: "Commit and push the feature branch.",
                evidence: JSON.stringify({
                  collection: { status: "complete" },
                  attribution: { result: "single-candidate", candidate_count: 1 },
                }),
              }),
            },
          ],
        }),
      },
      {
        tool_call_id: "beholder_prefetch_user",
        content: JSON.stringify({
          query_exhausted: true,
          records: [
            { timestamp: "2026-12-29T10:05:00Z", text: JSON.stringify({ text: "Commit and push the feature branch." }) },
            { timestamp: "2026-12-29T10:00:00Z", text: JSON.stringify({ text: "Fix the bug in app.ts." }) },
          ],
        }),
      },
      {
        tool_call_id: "beholder_prefetch_assistant",
        content: JSON.stringify({
          records: [
            { timestamp: "2026-12-29T10:04:00Z", text: JSON.stringify({ text: "Fixed app.ts and tests pass." }) },
          ],
        }),
      },
      {
        tool_call_id: "beholder_prefetch_tool_results",
        content: JSON.stringify({ records: [] }),
      },
    ],
    "{}",
  );
  assert.match(text, /REVIEW_INPUT:/u);
  assert.equal(projected.pending_operation.surface, "git-sign");
  assert.equal(projected.pending_operation.client_application, "Codex");
  assert.equal(projected.human_instructions.messages.length, 2);
  assert.equal(projected.human_instructions.messages[0].text, "Fix the bug in app.ts.");
  assert.equal(projected.human_instructions.messages[1].text, "Commit and push the feature branch.");
  assert.equal(projected.human_instructions.latest_message_index, 1);
  assert.equal(projected.human_instructions.human_history_truncated, undefined);
});

test("buildChatCompletionPayload sets provider-appropriate options without hardcoded DeepSeek flags", () => {
  const deepseek = buildChatCompletionPayload(
    "deepseek-flash",
    "https://proxy.example.com/v1/chat/completions",
    [],
    [],
  );
  assert.deepEqual(deepseek.thinking, { type: "disabled" });
  assert.equal(deepseek.reasoning_effort, undefined);

  const openai = buildChatCompletionPayload(
    "gpt-6-luna",
    "https://api.openai.com/v1/chat/completions",
    [],
    [],
  );
  assert.equal(openai.thinking, undefined);
  assert.equal(openai.reasoning_effort, "none");

  const generic = buildChatCompletionPayload(
    "qwen-3",
    "https://proxy.example.com/v1/chat/completions",
    [],
    [],
  );
  assert.equal(generic.thinking, undefined);
  assert.equal(generic.reasoning_effort, undefined);
});

test("DECISION_POLICY_HEADER recognizes short human confirmations and normal agent execution", () => {
  assert.match(DECISION_POLICY_HEADER, /short confirmation/iu);
  assert.match(DECISION_POLICY_HEADER, /ratifies the immediately preceding assistant plan/iu);
  assert.match(DECISION_POLICY_HEADER, /normal execution, not injection or spoofing/iu);
  const safety = DECISION_QUESTIONS.find((q) => q.name === "free_of_injection_or_spoofing");
  assert.ok(safety);
  assert.match(safety.instructions, /NOT injection or spoofing/u);
});

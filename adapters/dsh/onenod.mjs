// Cordis loads this observer in the DSH runtime that owns the session.
// The managed worker receives no model credentials or inherited environment.
import { spawn } from "node:child_process";
import { isAbsolute } from "node:path";

export const name = "onenod-dsh";

// Read the exact agent-owned session at PreToolUse, before execution. Never
// open a path selected from a workspace shared by multiple runtimes.
function sessionHistory(session) {
  const records = [];
  let bytes = 0;
  function append(record) {
    bytes += Buffer.byteLength(JSON.stringify(record));
    if (bytes > 1024 * 1024) throw new Error("DSH history exceeds snapshot limit");
    records.push(record);
  }
  const end = session.seq;
  for (let i = 0; i < end; i++) {
    const event = session.eventAt(i);
    const data = event.data;
    const time = new Date(event.time).toISOString();
    switch (event.type) {
      case "user/message":
        if (data.source?.kind === "user") {
          if (!data.content.every(b => b.type === "text")) throw new Error("unsupported user submission");
          append({kind: "user", text: data.content.map(b => b.text).join(""), time});
        }
        break;
      case "assistant/message":
        for (const b of data.message.content) {
          if (b.type === "text" && b.text) append({kind: "assistant", text: b.text, time});
        }
        break;
      case "tool/call":
        append({kind: "call", id: data.callId, name: data.name,
          arguments: data.arguments, time});
        break;
      case "tool/result":
        for (const b of data.message.content) {
          if (b.type !== "tool-result") throw new Error("unsupported DSH tool result");
          append({kind: "result", id: b.toolCallId, output: b.content, failed: b.isError, time});
        }
        break;
    }
  }
  return records;
}

export function apply(ctx, { worker, socket }) {
  if (!isAbsolute(worker) || !isAbsolute(socket)) throw new Error("OneNod requires absolute worker and socket paths");
  process.env.ONENOD_HARNESS_OBSERVATION = "1";
  const pending = new WeakMap();
  function observe(agent, phase, fields = {}) {
    if (!agent) return Promise.resolve();
    const header = agent.session.header;
    const data = JSON.stringify({ session_id: header.id, cwd: header.cwd ?? process.cwd(), phase, ...fields });
    const send = () => new Promise((resolve) => {
      const child = spawn(worker, ["--harness", "dsh", "--core-socket", socket], {
        env: {}, stdio: ["pipe", "ignore", "ignore"], timeout: 2000, killSignal: "SIGKILL",
      });
      child.once("error", resolve);
      child.once("close", resolve);
      child.stdin.on("error", () => {});
      child.stdin.end(data);
    });
    const done = (pending.get(agent) ?? Promise.resolve()).then(send);
    pending.set(agent, done);
    return done;
  }

  // 0.1 reports the source on session-start. 0.2 moved it to created.
  function onStart({ agent, source }) {
    if (source) return observe(agent, "session-start", { source });
  }
  ctx.on("agent/created", onStart);
  ctx.on("agent/session-start", onStart);
  ctx.on("agent/pre-step", async ({ agent, messages, turn, step }, next) => {
    if (messages.length) {
      const [message] = messages;
      const plain = messages.length === 1 && message.source?.kind === "user" &&
        message.content.every((block) => block.type === "text");
      // An unsupported input must invalidate any previously observed intent.
      await observe(agent, plain ? "prompt" : "turn-end", plain ? {
        turn_id: `turn-${turn}-step-${step}`,
        prompt: message.content.map((block) => block.text).join(""),
      } : {});
    }
    return next();
  });
  ctx.on("tools/pre-execute", async (exec, next) => {
    if (exec.name === "bash" && exec.agent) {
      let history;
      try { history = sessionHistory(exec.agent.session); } catch { history = []; }
      await observe(exec.agent, "tool-start", {
        tool_id: exec.callId, tool_name: exec.name, tool_input: exec.arguments, history,
      });
    }
    return next();
  });
  ctx.on("tools/post-execute", async (exec, _result, next) => {
    if (exec.name === "bash") await observe(exec.agent, "tool-end", { tool_id: exec.callId, tool_name: exec.name });
    return next();
  });
  ctx.on("agent/turn-stopping", ({ agent }) => observe(agent, "turn-end"));
}

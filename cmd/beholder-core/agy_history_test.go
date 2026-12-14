package main

import (
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func intPtr(v int) *int { return &v }

func TestObserveAgyCallAllowsOutOfOrderPostBeforePre(t *testing.T) {
	s := &nativeSession{id: "11111111-1111-4111-8111-111111111111"}
	defer s.closeReceipts()

	args := json.RawMessage(`{"Path":"/tmp/demo.txt"}`)
	result := json.RawMessage(`{"ok":true}`)

	// PostToolUse arrives before PreToolUse (concurrent hook subprocess race).
	endEvent := harnessEvent{
		Harness: "agy",
		Phase:   "tool-end",
		ToolID:  "call-1",
		Context: &nativeApprovalContext{
			Step:      intPtr(5),
			ToolName:  "read_file",
			ToolInput: args,
			Result:    result,
		},
	}
	if !s.observeAgyCall(endEvent) {
		t.Fatal("expected out-of-order tool-end to be accepted")
	}
	if !s.agyCalls[5].ended || !s.agyCalls[5].sawEnd || s.agyCalls[5].sawStart {
		t.Fatalf("unexpected receipt state after tool-end: %+v", s.agyCalls[5])
	}

	// Matching PreToolUse arrives milliseconds later and corroborates the receipt.
	startEvent := harnessEvent{
		Harness: "agy",
		Phase:   "tool-start",
		ToolID:  "call-1",
		Context: &nativeApprovalContext{
			Step:      intPtr(5),
			ToolName:  "read_file",
			ToolInput: json.RawMessage(`{ "Path" : "/tmp/demo.txt" }`),
		},
	}
	if !s.observeAgyCall(startEvent) {
		t.Fatal("expected matching late tool-start to be accepted")
	}
	if !s.agyCalls[5].sawStart || !s.agyCalls[5].sawEnd {
		t.Fatalf("expected both sawStart and sawEnd to be true: %+v", s.agyCalls[5])
	}

	// A duplicate or mismatched tool-start on the same step must still be rejected.
	if s.observeAgyCall(startEvent) {
		t.Fatal("expected duplicate tool-start to be rejected")
	}
	mismatchedEnd := harnessEvent{
		Harness: "agy",
		Phase:   "tool-end",
		ToolID:  "call-2",
		Context: &nativeApprovalContext{
			Step:      intPtr(6),
			ToolName:  "read_file",
			ToolInput: json.RawMessage(`{"Path":"/tmp/a"}`),
		},
	}
	if !s.observeAgyCall(mismatchedEnd) {
		t.Fatal("expected initial tool-end on step 6 to succeed")
	}
	mismatchedStart := harnessEvent{
		Harness: "agy",
		Phase:   "tool-start",
		ToolID:  "call-2",
		Context: &nativeApprovalContext{
			Step:      intPtr(6),
			ToolName:  "read_file",
			ToolInput: json.RawMessage(`{"Path":"/tmp/b"}`),
		},
	}
	if s.observeAgyCall(mismatchedStart) {
		t.Fatal("expected late tool-start with mismatched args to be rejected")
	}
}

func TestMatchesAgyCommandAllowsParallelNonShellSiblingsAndRejectsParallelShells(t *testing.T) {
	s := &nativeSession{id: "22222222-2222-4222-8222-222222222222"}
	defer s.closeReceipts()

	cmdArgs := map[string]json.RawMessage{
		"CommandLine": json.RawMessage(`"git commit -m test"`),
	}
	row := agyTranscriptRow{
		Index: intPtr(10),
		Calls: []struct {
			Name string
			Args map[string]json.RawMessage
		}{
			{Name: "update_steps", Args: map[string]json.RawMessage{"steps": json.RawMessage(`[]`)}},
			{Name: "run_command", Args: cmdArgs},
			{Name: "call_mcp_tool", Args: map[string]json.RawMessage{"ToolName": json.RawMessage(`"notion-fetch"`)}},
		},
	}

	ev := nativeApprovalContext{
		ToolName:  "run_command",
		ToolInput: json.RawMessage(`{"CommandLine":"git commit -m test"}`),
		Step:      intPtr(12),
	}

	// Non-shell siblings (steps 11 and 13) have not ended or arrived yet;
	// run_command must still match because it is the unique shell call in the batch.
	if !s.matchesAgyCommand(row, ev) {
		t.Fatal("expected unique run_command alongside in-flight non-shell siblings to match")
	}

	// Two run_command calls in the same batch must still be rejected.
	dualShellRow := agyTranscriptRow{
		Index: intPtr(20),
		Calls: []struct {
			Name string
			Args map[string]json.RawMessage
		}{
			{Name: "run_command", Args: cmdArgs},
			{Name: "run_command", Args: map[string]json.RawMessage{"CommandLine": json.RawMessage(`"ls"`)}},
		},
	}
	ev2 := nativeApprovalContext{
		ToolName:  "run_command",
		ToolInput: json.RawMessage(`{"CommandLine":"git commit -m test"}`),
		Step:      intPtr(21),
	}
	if s.matchesAgyCommand(dualShellRow, ev2) {
		t.Fatal("expected batch with two run_command calls to be rejected")
	}
}

func TestCaptureAgyHistoryWithInFlightNonShellSibling(t *testing.T) {
	root := t.TempDir()
	sessionID := "33333333-3333-4333-8333-333333333333"
	logDir := filepath.Join(root, sessionID, ".system_generated", "logs")
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		t.Fatal(err)
	}
	transcriptPath := filepath.Join(logDir, "transcript_full.jsonl")
	prompt := "commit my changes"
	userLine := `{"step_index":0,"created_at":"2026-12-14T10:00:00Z","type":"USER_INPUT","source":"USER_EXPLICIT","status":"DONE","content":"<USER_REQUEST>\ncommit my changes\n</USER_REQUEST>"}` + "\n"
	plannerLine := `{"step_index":1,"created_at":"2026-12-14T10:00:01Z","type":"PLANNER_RESPONSE","source":"MODEL","status":"DONE","content":"","tool_calls":[{"name":"update_steps","args":{"steps":[]}},{"name":"run_command","args":{"CommandLine":"git commit -m ok"}},{"name":"call_mcp_tool","args":{"ToolName":"noop"}}]}` + "\n"
	if err := os.WriteFile(transcriptPath, []byte(userLine), 0o600); err != nil {
		t.Fatal(err)
	}

	store, err := newNativeEvidenceStore("agy", root, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.root.Close()

	uid := uint32(os.Getuid())
	s := &nativeSession{id: sessionID, seen: map[string]bool{}, active: map[string]*nativeTool{}}
	defer s.closeReceipts()

	promptCtx := nativeApprovalContext{
		EventName:      "PreInvocation",
		TranscriptPath: transcriptPath,
		CWD:            root,
		Prompt:         prompt,
	}
	_, source, step, err := store.readTurn(s, promptCtx, uid, nativeTurnRead{})
	if err != nil {
		t.Fatalf("readTurn(PreInvocation) failed: %v", err)
	}
	s.agyFile, s.agyOffset, s.agyFirst = source.file, source.start, source.first
	s.agyPrompts = map[int]agyPromptReceipt{step: {length: len(prompt), digest: sha256.Sum256([]byte(prompt))}}
	s.activeTurn = true
	s.anchor = &nativeAnchor{step: step, file: source.file, prompt: sha256.Sum256([]byte(prompt)), prefixHash: source.digest, prefixSize: source.size, turnOffset: source.turnOffset}

	// Append the model's PLANNER_RESPONSE containing a parallel non-shell batch.
	f, err := os.OpenFile(transcriptPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(plannerLine); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	// Only run_command (step 3) has recorded PreToolUse; sibling update_steps (step 2)
	// and call_mcp_tool (step 4) are still in flight with no hook receipts yet.
	toolInput := json.RawMessage(`{"CommandLine":"git commit -m ok"}`)
	if !s.observeAgyCall(harnessEvent{
		Harness: "agy",
		Phase:   "tool-start",
		ToolID:  "cmd-1",
		Context: &nativeApprovalContext{Step: intPtr(3), ToolName: "run_command", ToolInput: toolInput},
	}) {
		t.Fatal("observeAgyCall(run_command) failed")
	}

	toolCtx := nativeApprovalContext{
		EventName:      "PreToolUse",
		TranscriptPath: transcriptPath,
		CWD:            root,
		Prompt:         prompt,
		ToolName:       "run_command",
		ToolInput:      toolInput,
		Step:           intPtr(3),
	}
	_, toolSrc, toolStep, err := store.readTurn(s, toolCtx, uid, nativeTurnRead{})
	if err != nil {
		t.Fatalf("readTurn(PreToolUse) failed: %v", err)
	}
	tool := &nativeTool{source: *toolSrc, event: toolCtx, step: toolStep}

	snap, err := store.captureAgyHistory(s, tool, "cmd-1", uid)
	if err != nil {
		t.Fatalf("captureAgyHistory failed with in-flight non-shell siblings: %v", err)
	}
	defer snap.close()
	if len(snap.Data) == 0 {
		t.Fatal("expected non-empty captured history")
	}
}

func errorCode(r wireResponse) string {
	if r.ErrorCode == nil {
		return ""
	}
	return *r.ErrorCode
}

func appendLine(t *testing.T, path, line string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(line + "\n"); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestObserveNativeAgyRecoveryAndActiveCleanup(t *testing.T) {
	root := t.TempDir()
	sessionID := "44444444-4444-4444-8444-444444444444"
	logDir := filepath.Join(root, sessionID, ".system_generated", "logs")
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		t.Fatal(err)
	}
	transcriptPath := filepath.Join(logDir, "transcript_full.jsonl")
	appendLine(t, transcriptPath, `{"step_index":0,"created_at":"2026-12-14T10:00:00Z","type":"USER_INPUT","source":"USER_EXPLICIT","status":"DONE","content":"<USER_REQUEST>\nfirst turn\n</USER_REQUEST>"}`)

	store, err := newNativeEvidenceStore("agy", root, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.root.Close()

	uid := uint32(os.Getuid())
	hookPath := filepath.Join(root, "beholder-hook")
	run := processIdentity{PID: 4242, StartSeconds: 100, StartMicroseconds: 1, UID: uid, RealUID: uid, Path: "/tmp/agy"}
	peer := processChain{
		Nodes: []processIdentity{
			{PID: 4243, ParentPID: 4242, StartSeconds: 100, StartMicroseconds: 2, UID: uid, RealUID: uid, Path: hookPath},
			run,
		},
	}
	b := &broker{
		allowedUID:      uid,
		trustedHookPath: hookPath,
		trustMode:       "development",
		now:             time.Now,
		processAlive:    func(processIdentity) bool { return true },
		nativeStores:    []*nativeEvidenceStore{store},
	}

	// 1. Anchor turn 0 via PreInvocation.
	resp := b.observeNative(store, harnessEvent{
		Harness:   "agy",
		Phase:     "prompt",
		SessionID: sessionID,
		Context: &nativeApprovalContext{
			EventName:      "PreInvocation",
			TranscriptPath: transcriptPath,
			CWD:            root,
			Prompt:         "first turn",
		},
	}, peer)
	if !resp.Accepted {
		t.Fatalf("PreInvocation turn 0 failed: %+v", resp)
	}

	// 2. Fast shell command where PostToolUse arrives before PreToolUse must not leave a stale active entry.
	fastInput := json.RawMessage(`{"CommandLine":"echo fast"}`)
	resp = b.observeNative(store, harnessEvent{
		Harness:   "agy",
		Phase:     "tool-end",
		SessionID: sessionID,
		ToolID:    "fast-1",
		Context: &nativeApprovalContext{
			EventName:      "PostToolUse",
			TranscriptPath: transcriptPath,
			CWD:            root,
			Prompt:         "first turn",
			ToolName:       "run_command",
			ToolInput:      fastInput,
			Step:           intPtr(2),
			Result:         json.RawMessage(`{"ok":true}`),
		},
	}, peer)
	if !resp.Accepted {
		t.Fatalf("out-of-order shell tool-end failed: %+v", resp)
	}
	resp = b.observeNative(store, harnessEvent{
		Harness:   "agy",
		Phase:     "tool-start",
		SessionID: sessionID,
		ToolID:    "fast-1",
		Context: &nativeApprovalContext{
			EventName:      "PreToolUse",
			TranscriptPath: transcriptPath,
			CWD:            root,
			Prompt:         "first turn",
			ToolName:       "run_command",
			ToolInput:      fastInput,
			Step:           intPtr(2),
		},
	}, peer)
	if !resp.Accepted {
		t.Fatalf("late shell tool-start failed: %+v", resp)
	}
	s := store.sessions[rawProcessRef(run)]
	if len(s.active) != 0 {
		t.Fatalf("expected s.active to remain empty after already-ended shell tool-start, got %+v", s.active)
	}

	// 3. A rejected tool-start (agy-turn-unverified) must clean up s.active instead of leaking nil.
	appendLine(t, transcriptPath, `{"step_index":1,"created_at":"2026-12-14T10:00:01Z","type":"PLANNER_RESPONSE","source":"MODEL","status":"DONE","content":"","tool_calls":[{"name":"run_command","args":{"CommandLine":"cmd1"}},{"name":"run_command","args":{"CommandLine":"cmd2"}}]}`)
	resp = b.observeNative(store, harnessEvent{
		Harness:   "agy",
		Phase:     "tool-start",
		SessionID: sessionID,
		ToolID:    "bad-dual-1",
		Context: &nativeApprovalContext{
			EventName:      "PreToolUse",
			TranscriptPath: transcriptPath,
			CWD:            root,
			Prompt:         "first turn",
			ToolName:       "run_command",
			ToolInput:      json.RawMessage(`{"CommandLine":"cmd1"}`),
			Step:           intPtr(3),
		},
	}, peer)
	if resp.Accepted || errorCode(resp) != "agy-turn-unverified" {
		t.Fatalf("expected agy-turn-unverified for dual run_command batch, got accepted=%v code=%q", resp.Accepted, errorCode(resp))
	}
	if len(s.active) != 0 {
		t.Fatalf("expected failed tool-start to clean up s.active, got %+v", s.active)
	}

	// 4. An agy-call-unverified error invalidates the current turn but does NOT poison s.conflict permanently.
	resp = b.observeNative(store, harnessEvent{
		Harness:   "agy",
		Phase:     "tool-start",
		SessionID: sessionID,
		ToolID:    "fast-1",
		Context: &nativeApprovalContext{
			EventName:      "PreToolUse",
			TranscriptPath: transcriptPath,
			CWD:            root,
			Prompt:         "first turn",
			ToolName:       "run_command",
			ToolInput:      fastInput,
			Step:           intPtr(2), // duplicate tool-start on step 2
		},
	}, peer)
	if resp.Accepted || errorCode(resp) != "agy-call-unverified" {
		t.Fatalf("expected agy-call-unverified for duplicate step, got accepted=%v code=%q", resp.Accepted, errorCode(resp))
	}
	if s.conflict {
		t.Fatal("expected agy-call-unverified NOT to permanently set s.conflict")
	}
	if s.activeTurn {
		t.Fatal("expected agy-call-unverified to invalidate activeTurn")
	}

	// 5. A new user turn on the same runtime recovers cleanly after agy-call-unverified.
	appendLine(t, transcriptPath, `{"step_index":2,"created_at":"2026-12-14T10:00:02Z","type":"GENERIC","source":"MODEL","status":"DONE","content":"done"}`)
	appendLine(t, transcriptPath, `{"step_index":3,"created_at":"2026-12-14T10:00:03Z","type":"USER_INPUT","source":"USER_EXPLICIT","status":"DONE","content":"<USER_REQUEST>\nsecond turn\n</USER_REQUEST>"}`)
	resp = b.observeNative(store, harnessEvent{
		Harness:   "agy",
		Phase:     "prompt",
		SessionID: sessionID,
		Context: &nativeApprovalContext{
			EventName:      "PreInvocation",
			TranscriptPath: transcriptPath,
			CWD:            root,
			Prompt:         "second turn",
		},
	}, peer)
	if !resp.Accepted {
		t.Fatalf("expected next turn PreInvocation to recover cleanly, got %+v", resp)
	}
	if !s.activeTurn {
		t.Fatal("expected activeTurn to be true on recovered turn")
	}

	// 6. True cross-session runtime sharing MUST still permanently trigger shared-runtime.
	resp = b.observeNative(store, harnessEvent{
		Harness:   "agy",
		Phase:     "prompt",
		SessionID: "55555555-5555-4555-8555-555555555555",
		Context: &nativeApprovalContext{
			EventName:      "PreInvocation",
			TranscriptPath: transcriptPath,
			CWD:            root,
			Prompt:         "second turn",
		},
	}, peer)
	if resp.Accepted || errorCode(resp) != "shared-runtime" || !s.conflict {
		t.Fatalf("expected shared-runtime and s.conflict=true for different session ID, got accepted=%v code=%q conflict=%v", resp.Accepted, errorCode(resp), s.conflict)
	}
}

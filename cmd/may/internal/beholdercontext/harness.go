package beholdercontext

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"path/filepath"
	"time"
)

// harnessEvent preserves the native session, lifecycle and decision context.
type harnessEvent struct {
	Harness   string           `json:"harness"`
	Phase     string           `json:"phase"`
	SessionID string           `json:"session_id"`
	ToolID    string           `json:"tool_id,omitempty"`
	Context   *approvalContext `json:"context,omitempty"`
}

// A harness describes the message and tool it observed. Core verifies the
// event source and owns all decisions about the actual requester operation.
type approvalContext struct {
	History        json.RawMessage `json:"history,omitempty"`
	Step           *int            `json:"step,omitempty"`
	Result         json.RawMessage `json:"result,omitempty"`
	Failed         bool            `json:"failed,omitempty"`
	StartSource    string          `json:"start_source,omitempty"`
	EventName      string          `json:"event_name"`
	TranscriptPath string          `json:"transcript_path"`
	CWD            string          `json:"cwd"`
	TurnID         string          `json:"turn_id,omitempty"`
	Prompt         string          `json:"prompt,omitempty"`
	ToolName       string          `json:"tool_name,omitempty"`
	ToolInput      json.RawMessage `json:"tool_input,omitempty"`
	Terminal       bool            `json:"terminal,omitempty"`
	Model          string          `json:"model,omitempty"`
	PermissionMode string          `json:"permission_mode,omitempty"`
}

type harnessAdapter func([]byte) (harnessEvent, error)

var harnessAdapters = map[string]harnessAdapter{"codex": decodeCodexHook, "agy": decodeAgyHook, "claude": decodeClaudeHook, "dsh": decodeDSHHook}

func decodeCodexHook(raw []byte) (harnessEvent, error) {
	var input hookInput
	if json.Unmarshal(raw, &input) != nil || !validHookEventInput(input) ||
		!safeJoinKey(input.SessionID) || (input.HookEventName != "SessionEnd" && !safeJoinKey(input.TurnID)) ||
		!filepath.IsAbs(input.TranscriptPath) || !filepath.IsAbs(input.CWD) ||
		(input.Model != "" && !safeLabel(input.Model)) || (input.PermissionMode != "" && !safePermissionMode(input.PermissionMode)) {
		return harnessEvent{}, errors.New("invalid Codex hook")
	}
	phase := map[string]string{"UserPromptSubmit": "prompt", "PreToolUse": "tool-start", "PostToolUse": "tool-end", "Stop": "turn-end", "Interrupt": "turn-end", "SessionEnd": "session-end"}[input.HookEventName]
	return harnessEvent{
		Harness: "codex", Phase: phase, SessionID: input.SessionID, ToolID: input.ToolUseID,
		Context: &approvalContext{
			EventName: input.HookEventName, TranscriptPath: input.TranscriptPath, CWD: input.CWD,
			TurnID: input.TurnID, Prompt: input.Prompt, ToolName: input.ToolName, ToolInput: input.ToolInput,
			Terminal: terminalToolResponse(input.ToolResponse), Model: input.Model, PermissionMode: input.PermissionMode,
		},
	}, nil
}

// The same native payload is used by standalone agy and its ACP workers.
// Core corroborates lastUserInput against the current explicit native turn.
func decodeAgyHook(raw []byte) (harnessEvent, error) {
	var input struct {
		Step       *int            `json:"stepIdx"`
		Result     json.RawMessage `json:"result"`
		Error      string          `json:"error"`
		Event      string          `json:"hookEventName"`
		Transcript string          `json:"transcriptPath"`
		CWD        string          `json:"cwd"`
		Prompt     string          `json:"lastUserInput"`
		Session    string          `json:"conversationId"`
		Tool       struct {
			ID   string          `json:"id"`
			Name string          `json:"name"`
			Args json.RawMessage `json:"args"`
		} `json:"toolCall"`
	}
	if json.Unmarshal(raw, &input) != nil || !safeJoinKey(input.Session) {
		return harnessEvent{}, errors.New("invalid agy session")
	}
	phase := map[string]string{"PreToolUse": "tool-start", "PostToolUse": "tool-end", "SessionStart": "session-start", "PreInvocation": "prompt", "Stop": "turn-end"}[input.Event]
	if phase == "" || ((phase == "tool-start" || phase == "tool-end") && (input.Tool.Name == "" || !safeLabel(input.Tool.ID))) {
		return harnessEvent{}, errors.New("unsupported agy hook")
	}
	// Failed tools can supply the native error separately from their output.
	if phase == "tool-end" && input.Error != "" {
		result, err := json.Marshal(struct {
			Output json.RawMessage `json:"output,omitempty"`
			Error  string          `json:"error"`
		}{input.Result, input.Error})
		if err != nil {
			return harnessEvent{}, err
		}
		input.Result = result
	}
	return harnessEvent{
		Harness: "agy", Phase: phase, SessionID: input.Session, ToolID: input.Tool.ID,
		Context: &approvalContext{
			EventName: input.Event, TranscriptPath: input.Transcript, CWD: input.CWD,
			Prompt: input.Prompt, ToolName: input.Tool.Name, ToolInput: input.Tool.Args, Step: input.Step, Result: input.Result, Failed: input.Error != "",
		},
	}, nil
}

// Claude's native user submission and Bash invocation are separate receipts.
func decodeClaudeHook(raw []byte) (harnessEvent, error) {
	var v struct {
		Session    string          `json:"session_id"`
		Transcript string          `json:"transcript_path"`
		CWD        string          `json:"cwd"`
		Event      string          `json:"hook_event_name"`
		Source     string          `json:"source"`
		PromptID   string          `json:"prompt_id"`
		Prompt     string          `json:"prompt"`
		ToolName   string          `json:"tool_name"`
		ToolID     string          `json:"tool_use_id"`
		Input      json.RawMessage `json:"tool_input"`
	}
	if json.Unmarshal(raw, &v) != nil || !safeJoinKey(v.Session) || !filepath.IsAbs(v.Transcript) || !filepath.IsAbs(v.CWD) {
		return harnessEvent{}, errors.New("invalid Claude hook")
	}
	phase := map[string]string{"SessionStart": "session-start", "UserPromptSubmit": "prompt", "PreToolUse": "tool-start", "PostToolUse": "tool-end", "PostToolUseFailure": "tool-end", "Stop": "turn-end", "StopFailure": "turn-end", "SessionEnd": "session-end", "PreCompact": "session-end"}[v.Event]
	if phase == "" || (phase == "prompt" && (!safeJoinKey(v.PromptID) || v.Prompt == "")) || ((phase == "tool-start" || phase == "tool-end") && (v.ToolName != "Bash" || !safeLabel(v.ToolID))) {
		return harnessEvent{}, errors.New("unsupported Claude hook")
	}
	return harnessEvent{Harness: "claude", Phase: phase, SessionID: v.Session, ToolID: v.ToolID, Context: &approvalContext{
		EventName: v.Event, StartSource: v.Source, TurnID: v.PromptID, TranscriptPath: v.Transcript, CWD: v.CWD, Prompt: v.Prompt, ToolName: v.ToolName, ToolInput: v.Input,
	}}, nil
}

// DSH supplies typed user messages and execution events through its Cordis plugin.
func decodeDSHHook(raw []byte) (harnessEvent, error) {
	var v struct {
		History json.RawMessage `json:"history"`
		Session string          `json:"session_id"`
		Phase   string          `json:"phase"`
		CWD     string          `json:"cwd"`
		Source  string          `json:"source"`
		Prompt  string          `json:"prompt"`
		Turn    string          `json:"turn_id"`
		Tool    string          `json:"tool_name"`
		Call    string          `json:"tool_id"`
		Input   json.RawMessage `json:"tool_input"`
	}
	if json.Unmarshal(raw, &v) != nil || !safeJoinKey(v.Session) || !filepath.IsAbs(v.CWD) {
		return harnessEvent{}, errors.New("invalid dsh hook")
	}
	event := map[string]string{"session-start": "SessionStart", "prompt": "UserPromptSubmit", "tool-start": "PreToolUse", "tool-end": "PostToolUse", "turn-end": "Stop"}[v.Phase]
	if event == "" || ((v.Phase == "tool-start" || v.Phase == "tool-end") && (v.Tool != "bash" || !safeLabel(v.Call))) {
		return harnessEvent{}, errors.New("unsupported dsh hook")
	}
	return harnessEvent{Harness: "dsh", Phase: v.Phase, SessionID: v.Session, ToolID: v.Call, Context: &approvalContext{History: v.History, StartSource: v.Source, CWD: v.CWD, EventName: event, Prompt: v.Prompt, TurnID: v.Turn, ToolName: v.Tool, ToolInput: v.Input}}, nil
}

func relayEvent(socket, kind string, event harnessEvent) bool {
	conn, err := net.DialTimeout("unix", socket, 1500*time.Millisecond)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2500 * time.Millisecond))
	request := struct {
		Version int          `json:"schema_version"`
		Kind    string       `json:"kind"`
		Event   harnessEvent `json:"harness_event"`
	}{hookRelaySchemaVersion, kind, event}
	if json.NewEncoder(conn).Encode(request) != nil {
		return false
	}
	var response hookRelayResponse
	return json.NewDecoder(io.LimitReader(conn, 4096)).Decode(&response) == nil && response.SchemaVersion == hookRelaySchemaVersion && response.Accepted && response.ErrorCode == nil
}

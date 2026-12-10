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

var harnessAdapters = map[string]harnessAdapter{"codex": decodeCodexHook, "agy": decodeAgyHook}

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
		Event      string `json:"hookEventName"`
		Transcript string `json:"transcriptPath"`
		CWD        string `json:"cwd"`
		Prompt     string `json:"lastUserInput"`
		Session    string `json:"conversationId"`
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
	if phase == "" || ((phase == "tool-start" || phase == "tool-end") && (input.Tool.Name != "run_command" || !safeLabel(input.Tool.ID))) {
		return harnessEvent{}, errors.New("unsupported agy hook")
	}
	return harnessEvent{
		Harness: "agy", Phase: phase, SessionID: input.Session, ToolID: input.Tool.ID,
		Context: &approvalContext{
			EventName: input.Event, TranscriptPath: input.Transcript, CWD: input.CWD,
			Prompt: input.Prompt, ToolName: input.Tool.Name, ToolInput: input.Tool.Args,
		},
	}, nil
}

func relayEvent(socket, kind string, event harnessEvent) bool {
	conn, err := net.DialTimeout("unix", socket, time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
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

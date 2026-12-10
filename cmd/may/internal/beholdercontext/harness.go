package beholdercontext

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"path/filepath"
	"time"
)

// harnessEvent is a native observation. Only the Codex adapter currently
// supplies the additional evidence consumed by the managed approval path.
type harnessEvent struct {
	Harness          string `json:"harness"`
	Phase            string `json:"phase"`
	SessionID        string `json:"session_id"`
	ToolID           string `json:"tool_id,omitempty"`
	protectedContext *hookInput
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
	return harnessEvent{Harness: "codex", Phase: phase, SessionID: input.SessionID, ToolID: input.ToolUseID, protectedContext: &input}, nil
}

// The same native payload is used by standalone agy and its ACP workers.
// Do not synthesize a human submission or turn ID from lastUserInput.
func decodeAgyHook(raw []byte) (harnessEvent, error) {
	var input struct {
		Event   string `json:"hookEventName"`
		Session string `json:"conversationId"`
		Tool    struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"toolCall"`
	}
	if json.Unmarshal(raw, &input) != nil || !safeJoinKey(input.Session) {
		return harnessEvent{}, errors.New("invalid agy session")
	}
	phase := map[string]string{"PreToolUse": "tool-start", "PostToolUse": "tool-end", "SessionStart": "session-start", "Stop": "turn-end"}[input.Event]
	if phase == "" || ((phase == "tool-start" || phase == "tool-end") && (input.Tool.Name != "run_command" || !safeLabel(input.Tool.ID))) {
		return harnessEvent{}, errors.New("unsupported agy hook")
	}
	return harnessEvent{Harness: "agy", Phase: phase, SessionID: input.Session, ToolID: input.Tool.ID}, nil
}

func relayProbe(socket string, event harnessEvent) bool {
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
	}{hookRelaySchemaVersion, "harness-hook", event}
	if json.NewEncoder(conn).Encode(request) != nil {
		return false
	}
	var response hookRelayResponse
	return json.NewDecoder(io.LimitReader(conn, 4096)).Decode(&response) == nil && response.SchemaVersion == hookRelaySchemaVersion && response.Accepted && response.ErrorCode == nil
}

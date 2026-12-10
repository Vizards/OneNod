package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
)

var errHistory = errors.New("native history unavailable")

// Adapters populate only visible conversation text and native tool exchanges.
// The session comes from the bound runtime. A result never becomes a user row.
type historyRecord struct {
	Kind      string          `json:"kind"`
	Text      string          `json:"text,omitempty"`
	ID        string          `json:"id,omitempty"`
	Name      string          `json:"name,omitempty"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
	Output    json.RawMessage `json:"output,omitempty"`
	Failed    bool            `json:"failed,omitempty"`
	Time      string          `json:"time,omitempty"`
}

func sameArguments(a, b json.RawMessage) bool {
	decode := func(raw json.RawMessage) (any, error) {
		var v any
		d := json.NewDecoder(bytes.NewReader(raw))
		d.UseNumber()
		err := d.Decode(&v)
		return v, err
	}
	x, e := decode(a)
	y, f := decode(b)
	return e == nil && f == nil && reflect.DeepEqual(x, y)
}

// DSH stores original JSON arguments as text. Unwrap them without converting
// integers through the JavaScript number representation.
func dshHistory(s *nativeSession, id string, c nativeApprovalContext) (nativeTranscript, error) {
	for i := range c.History {
		r := &c.History[i]
		if r.Kind == "call" && len(r.Arguments) > 0 && r.Arguments[0] == '"' {
			var original string
			if err := json.Unmarshal(r.Arguments, &original); err != nil {
				return nativeTranscript{}, errHistory
			}
			r.Arguments = json.RawMessage(original)
		}
	}
	return historySnapshot("dsh", s.prompts, c.History, id, c)
}

func historySnapshot(harness string, prompts []nativePromptReceipt, rows []historyRecord, id string, c nativeApprovalContext) (nativeTranscript, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	write := func(kind, at string, payload map[string]any) error {
		row := map[string]any{"type": kind, "payload": payload}
		if at != "" {
			row["timestamp"] = at
		}
		if err := enc.Encode(row); err != nil {
			return err
		}
		if buf.Len() > maxNativeSnapshot {
			return errHistory
		}
		return nil
	}
	calls := map[string]bool{}
	users := 0
	turn := ""
	lastPrompt := ""
	pending := false
	for _, r := range rows {
		p := map[string]any{"source": harness + "." + r.Kind}
		switch r.Kind {
		case "user", "assistant":
			if r.Text == "" {
				return nativeTranscript{}, errHistory
			}
			content := "output_text"
			if r.Kind == "user" {
				if pending || users >= len(prompts) || r.Text != prompts[users].Text {
					return nativeTranscript{}, errHistory
				}
				turn = prompts[users].ID
				users++
				lastPrompt = r.Text
				content = "input_text"
				if err := write("turn_context", r.Time, map[string]any{"turn_id": turn}); err != nil {
					return nativeTranscript{}, err
				}
			}
			p["type"], p["role"], p["content"] = "message", r.Kind, []map[string]string{{"type": content, "text": r.Text}}
		case "call":
			if _, dup := calls[r.ID]; dup || !safeLabel(r.ID) || r.Name == "" || !json.Valid(r.Arguments) {
				return nativeTranscript{}, errHistory
			}
			calls[r.ID] = false
			if r.ID == id {
				if r.Name != c.ToolName || !sameArguments(r.Arguments, c.ToolInput) {
					return nativeTranscript{}, errHistory
				}
				pending = true
			}
			p["type"], p["call_id"], p["name"], p["arguments"] = "function_call", r.ID, r.Name, r.Arguments
		case "result":
			done, ok := calls[r.ID]
			if !ok || done || r.ID == id || !json.Valid(r.Output) {
				return nativeTranscript{}, errHistory
			}
			calls[r.ID] = true
			p["type"], p["call_id"], p["output"], p["is_error"] = "function_call_output", r.ID, r.Output, r.Failed
		default:
			return nativeTranscript{}, errHistory
		}
		if turn == "" {
			return nativeTranscript{}, errHistory
		}
		p["turn_id"] = turn
		if err := write("response_item", r.Time, p); err != nil {
			return nativeTranscript{}, err
		}
	}
	if users == 0 || users != len(prompts) || lastPrompt != c.Prompt {
		return nativeTranscript{}, errHistory
	}
	if !pending {
		if err := write("response_item", "", map[string]any{"type": "function_call", "call_id": id, "name": c.ToolName, "arguments": c.ToolInput, "turn_id": turn, "source": harness + ".PreToolUse"}); err != nil {
			return nativeTranscript{}, err
		}
	}
	return nativeTranscript{Format: "native-history-v1", Data: buf.Bytes()}, nil
}

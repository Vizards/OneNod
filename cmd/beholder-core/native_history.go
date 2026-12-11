package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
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
	limit := maxNativeSnapshot
	if harness == "claude" {
		// Match the bound on the visible Claude projection. Larger-than-inline
		// snapshots use the same private transport as agy at admission.
		limit = maximumSessionLineSize
	}
	h := newHistoryEncoder(harness, id, c, &buf)
	users := 0
	for _, r := range rows {
		turn := ""
		if r.Kind == "user" {
			if users >= len(prompts) || r.Text != prompts[users].Text {
				return nativeTranscript{}, errHistory
			}
			turn = prompts[users].ID
			users++
		}
		if err := h.append(r, turn); err != nil || buf.Len() > limit {
			return nativeTranscript{}, errHistory
		}
	}
	if users == 0 || users != len(prompts) || h.lastPrompt != c.Prompt {
		return nativeTranscript{}, errHistory
	}
	if !h.pending {
		if err := h.pendingHook(); err != nil || buf.Len() > limit {
			return nativeTranscript{}, errHistory
		}
	}
	return nativeTranscript{Format: "native-history-v1", Data: buf.Bytes()}, nil
}

type historyEncoder struct {
	enc                           *json.Encoder
	harness, id, turn, lastPrompt string
	context                       nativeApprovalContext
	calls                         map[string]bool
	pending                       bool
}

func newHistoryEncoder(harness, id string, c nativeApprovalContext, w io.Writer) *historyEncoder {
	return &historyEncoder{enc: json.NewEncoder(w), harness: harness, id: id, context: c, calls: map[string]bool{}}
}
func (h *historyEncoder) write(kind, at string, payload map[string]any) error {
	row := map[string]any{"type": kind, "payload": payload}
	if at != "" {
		row["timestamp"] = at
	}
	return h.enc.Encode(row)
}
func (h *historyEncoder) pendingHook() error {
	return h.write("response_item", "", map[string]any{"type": "function_call", "call_id": h.id, "name": h.context.ToolName, "arguments": h.context.ToolInput, "turn_id": h.turn, "source": h.harness + ".PreToolUse"})
}
func (h *historyEncoder) append(r historyRecord, userTurn string) error {
	p := map[string]any{"source": h.harness + "." + r.Kind}
	switch r.Kind {
	case "user", "assistant":
		if r.Text == "" {
			return errHistory
		}
		content := "output_text"
		if r.Kind == "user" {
			if h.pending || userTurn == "" {
				return errHistory
			}
			h.turn, h.lastPrompt = userTurn, r.Text
			content = "input_text"
			if err := h.write("turn_context", r.Time, map[string]any{"turn_id": h.turn}); err != nil {
				return err
			}
		}
		p["type"], p["role"], p["content"] = "message", r.Kind, []map[string]string{{"type": content, "text": r.Text}}
	case "call":
		if _, dup := h.calls[r.ID]; dup || !safeLabel(r.ID) || r.Name == "" || !json.Valid(r.Arguments) {
			return errHistory
		}
		h.calls[r.ID] = false
		if r.ID == h.id {
			if r.Name != h.context.ToolName || !sameArguments(r.Arguments, h.context.ToolInput) {
				return errHistory
			}
			h.pending = true
		}
		p["type"], p["call_id"], p["name"], p["arguments"] = "function_call", r.ID, r.Name, r.Arguments
	case "result":
		done, ok := h.calls[r.ID]
		if !ok || done || r.ID == h.id || !json.Valid(r.Output) {
			return errHistory
		}
		h.calls[r.ID] = true
		p["type"], p["call_id"], p["output"], p["is_error"] = "function_call_output", r.ID, r.Output, r.Failed
	default:
		return errHistory
	}
	if h.turn == "" {
		return errHistory
	}
	p["turn_id"] = h.turn
	if err := h.write("response_item", r.Time, p); err != nil {
		return err
	}
	return nil
}

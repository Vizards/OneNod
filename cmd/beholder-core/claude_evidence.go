package main

import (
	"bytes"
	"encoding/json"
	"errors"
)

// Preserve the text received by the harness and its native turn identifier.
type nativePromptReceipt struct{ ID, Text string }

func (s *nativeSession) observeReceiptPrompt(harness string, e harnessEvent) bool {
	c := e.Context
	if e.Phase == "session-start" {
		return c.StartSource == "startup" && len(s.prompts) == 0
	}
	if (harness == "claude" && !nativeSessionID.MatchString(c.TurnID)) || !safeJoinKey(c.TurnID) || c.Prompt == "" || len(s.prompts) >= 256 || s.promptBytes+len(c.Prompt) > maxNativeSnapshot {
		return false
	}
	for _, p := range s.prompts {
		if p.ID == c.TurnID {
			return false
		}
	}
	s.generation++
	clear(s.active)
	s.activeTurn = true
	s.promptBytes += len(c.Prompt)
	s.prompts = append(s.prompts, nativePromptReceipt{c.TurnID, c.Prompt})
	return true
}

func (s *nativeSession) bindReceiptTool(harness string, c *nativeApprovalContext) string {
	if !s.activeTurn || len(s.prompts) == 0 {
		return harness + "-submission-missing"
	}
	current := s.prompts[len(s.prompts)-1]
	if c.TurnID != "" && c.TurnID != current.ID {
		return harness + "-submission-missing"
	}
	var input struct{ Command string }
	if json.Unmarshal(c.ToolInput, &input) != nil || input.Command == "" {
		return harness + "-tool-unverified"
	}
	c.Prompt = current.Text
	return ""
}

type claudeContentBlock struct{ Type, Text string }
type claudeTranscriptRow struct {
	Type, SessionID, PromptID string
	IsMeta, IsSidechain       bool
	Message                   struct {
		Role    string
		Content json.RawMessage
	}
}

// Claude serializes tool results as user rows too. Only plain human text that
// exactly matches the sequence of protected submit receipts can ground intent.
func verifyClaudeTranscript(raw []byte, s *nativeSession, e nativeApprovalContext) (int, error) {
	bad := errors.New("claude-turn-unverified")
	next := 0
	for line := range bytes.Lines(raw) {
		var r claudeTranscriptRow
		if json.Unmarshal(line, &r) != nil {
			return 0, bad
		}
		if r.Type != "user" || r.IsMeta || r.IsSidechain {
			continue
		}
		if r.SessionID != s.id || r.Message.Role != "user" {
			return 0, bad
		}
		var message string
		if json.Unmarshal(r.Message.Content, &message) != nil {
			var blocks []claudeContentBlock
			if json.Unmarshal(r.Message.Content, &blocks) != nil || len(blocks) == 0 {
				return 0, bad
			}
			tools := 0
			for _, block := range blocks {
				switch block.Type {
				case "text":
					message = block.Text
				case "tool_result":
					tools++
				default:
					return 0, bad
				}
			}
			if tools == len(blocks) {
				continue
			}
			if tools != 0 || len(blocks) != 1 {
				return 0, bad
			}
		}
		if next >= len(s.prompts) || s.prompts[next].ID != r.PromptID || s.prompts[next].Text != message {
			return 0, bad
		}
		next++
	}
	if next == 0 || next != len(s.prompts) || s.prompts[next-1].Text != e.Prompt {
		return 0, bad
	}
	return next - 1, nil
}

// The indexed response-item encoding is shared with the existing retrieval
// engine and records only the observed prompts and current invocation.
func receiptSnapshot(harness string, s *nativeSession, toolID string, event nativeApprovalContext) (nativeTranscript, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	write := func(kind string, payload map[string]any) error {
		return enc.Encode(map[string]any{"type": kind, "payload": payload})
	}
	for _, prompt := range s.prompts {
		if err := write("turn_context", map[string]any{"turn_id": prompt.ID}); err != nil {
			return nativeTranscript{}, err
		}
		if err := write("response_item", map[string]any{"type": "message", "role": "user", "turn_id": prompt.ID, "source": harness + ".UserPromptSubmit",
			"content": []map[string]string{{"type": "input_text", "text": prompt.Text}},
		}); err != nil {
			return nativeTranscript{}, err
		}
	}
	if err := write("response_item", map[string]any{"type": "function_call", "name": event.ToolName, "call_id": toolID, "source": harness + ".PreToolUse", "arguments": event.ToolInput,
		"coverage": "Harness-reported user submissions and this pending shell call. Assistant dialogue, tool outputs and attachments are outside this snapshot.",
	}); err != nil {
		return nativeTranscript{}, err
	}
	if buf.Len() > maxNativeSnapshot {
		return nativeTranscript{}, errors.New("receipt-snapshot-too-large")
	}
	return nativeTranscript{Format: "native-hook-receipts-v1", Data: buf.Bytes()}, nil
}

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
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
	Type, SessionID, PromptID   string
	UUID, ParentUUID, Timestamp string
	IsMeta, IsSidechain         bool
	Message                     struct {
		Role    string
		Content json.RawMessage
	}
}

// Project JSONL one record at a time. Large attachment payloads and API
// snapshots are not conversation history. Keep their chain links because a
// later message can point to one of them as its parent.
func readClaudeRows(src io.Reader) ([]byte, error) {
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	scanner := newSessionScanner(src)
	for scanner.Scan() {
		var row claudeTranscriptRow
		if err := json.Unmarshal(scanner.Bytes(), &row); err != nil {
			return nil, err
		}
		if row.IsSidechain {
			continue
		}
		if row.IsMeta || (row.Type != "user" && row.Type != "assistant") {
			if row.UUID == "" {
				continue
			}
			row.Message.Content = nil
		}
		if err := enc.Encode(row); err != nil {
			return nil, err
		}
		if out.Len() > maximumSessionLineSize {
			return nil, errHistory
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// Tool results also have the user role. Match prompt text to the protected
// submit receipts for this session and turn.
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

// Follow the main transcript in append order. A branched or partial chain
// cannot establish which earlier tool output belongs to the current task.
func claudeHistory(raw []byte, s *nativeSession) ([]historyRecord, error) {
	var rows []historyRecord
	// Attachments and bookkeeping can be sibling nodes of the next message.
	// Track the nearest visible message through those rows. Only a fork in
	// the actual conversation makes attribution ambiguous.
	lastMessage := ""
	ancestors := map[string]string{"": ""}
	for line := range bytes.Lines(raw) {
		var v claudeTranscriptRow
		if json.Unmarshal(line, &v) != nil {
			return nil, errHistory
		}
		if v.IsSidechain {
			continue
		}
		parent, known := ancestors[v.ParentUUID]
		if v.UUID != "" {
			if _, duplicate := ancestors[v.UUID]; duplicate || !known || v.SessionID != s.id {
				return nil, errHistory
			}
			ancestors[v.UUID] = parent
		}
		if v.IsMeta || (v.Type != "assistant" && v.Type != "user") {
			continue
		}
		if parent != lastMessage || v.UUID == "" || v.Message.Role != v.Type {
			return nil, errHistory
		}
		lastMessage = v.UUID
		ancestors[v.UUID] = v.UUID
		var text string
		if json.Unmarshal(v.Message.Content, &text) == nil {
			rows = append(rows, historyRecord{Kind: v.Type, Text: text, Time: v.Timestamp})
			continue
		}
		var blocks []struct {
			Type, Text, ID, Name string
			ToolUseID            string `json:"tool_use_id"`
			Input, Content       json.RawMessage
			IsError              bool `json:"is_error"`
		}
		if json.Unmarshal(v.Message.Content, &blocks) != nil {
			return nil, errHistory
		}
		for _, b := range blocks {
			r := historyRecord{Time: v.Timestamp}
			switch {
			case b.Type == "text" && b.Text != "":
				r.Kind, r.Text = v.Type, b.Text
			case v.Type == "assistant" && b.Type == "tool_use":
				r.Kind, r.ID, r.Name, r.Arguments = "call", b.ID, b.Name, b.Input
			case v.Type == "user" && b.Type == "tool_result":
				r.Kind, r.ID, r.Output, r.Failed = "result", b.ToolUseID, b.Content, b.IsError
			case v.Type == "assistant" && (b.Type == "thinking" || b.Type == "redacted_thinking" || b.Type == "text"):
				continue
			default:
				return nil, errHistory
			}
			rows = append(rows, r)
		}
	}
	return rows, nil
}

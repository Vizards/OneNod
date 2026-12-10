package main

import (
	"bytes"
	"encoding/json"
	"fmt"
)

type agyCallReceipt struct {
	id     string
	name   string
	args   json.RawMessage
	result json.RawMessage
	failed bool
	ended  bool
}

// agy omits call IDs in its planner JSONL. The native hooks carry both
// the call ID and the execution step, including for concurrently planned tools.
func (s *nativeSession) observeAgyCall(event harnessEvent) bool {
	c := event.Context
	if c.Step == nil || *c.Step < 0 || !safeLabel(event.ToolID) || c.ToolName == "" || !json.Valid(c.ToolInput) {
		return false
	}
	if s.agyCalls == nil {
		s.agyCalls = make(map[int]*agyCallReceipt)
	}
	step := *c.Step
	call := s.agyCalls[step]
	if event.Phase == "tool-start" {
		if call != nil || len(s.agyCalls) >= 4096 {
			return false
		}
		s.historyBytes += len(c.ToolInput) + len(event.ToolID) + len(c.ToolName)
		if s.historyBytes > maxNativeSnapshot {
			return false
		}
		s.agyCalls[step] = &agyCallReceipt{id: event.ToolID, name: c.ToolName, args: c.ToolInput}
		return true
	}
	if call == nil || call.id != event.ToolID || call.name != c.ToolName || !sameArguments(call.args, c.ToolInput) || call.ended || (len(c.Result) > 0 && !json.Valid(c.Result)) {
		return false
	}
	s.historyBytes += len(c.Result)
	if s.historyBytes > maxNativeSnapshot {
		return false
	}
	call.result, call.failed, call.ended = c.Result, c.Failed, true
	return true
}

func agyHistory(raw []byte, s *nativeSession, id string, c nativeApprovalContext) (nativeTranscript, error) {
	pendingMatched := false
	var rows []historyRecord
	var prompts []nativePromptReceipt
	var native []agyTranscriptRow
	for l := range bytes.Lines(raw) {
		var r agyTranscriptRow
		if json.Unmarshal(l, &r) != nil {
			return nativeTranscript{}, errHistory
		}
		native = append(native, r)
	}
	for i, r := range native {
		if r.Type == "USER_INPUT" {
			prompt, ok := s.agyPrompts[i]
			if !ok || !r.matchesPrompt(prompt) {
				return nativeTranscript{}, errHistory
			}
			prompts = append(prompts, nativePromptReceipt{fmt.Sprintf("agy-step-%d", i), prompt})
			rows = append(rows, historyRecord{Kind: "user", Text: prompt, Time: r.Created})
		}
		if r.Type == "PLANNER_RESPONSE" && r.Source == "MODEL" {
			if r.Content != "" {
				rows = append(rows, historyRecord{Kind: "assistant", Text: r.Content, Time: r.Created})
			}
			// No positional guess: verify each planner argument against the receipt
			// for its native execution step before exposing the hook's call ID.
			matched := make([]bool, len(r.Calls))
			for j := i + 1; j <= len(native); j++ {
				if j < len(native) && (native[j].Type == "PLANNER_RESPONSE" || native[j].Type == "USER_INPUT") {
					break
				}
				call := s.agyCalls[j]
				if call == nil {
					continue
				}
				k := -1
				for n, plan := range r.Calls {
					args, err := json.Marshal(plan.Args)
					if !matched[n] && plan.Name == call.name && err == nil && sameArguments(args, call.args) {
						k = n
						break
					}
				}
				if k < 0 {
					return nativeTranscript{}, errHistory
				}
				matched[k] = true
				if call.id == id {
					pendingMatched = true
				}
				rows = append(rows, historyRecord{Kind: "call", ID: call.id, Name: call.name, Arguments: call.args, Time: r.Created})
			}
			for _, ok := range matched {
				if !ok {
					return nativeTranscript{}, errHistory
				}
			}
		}
		if call := s.agyCalls[i]; call != nil && call.ended {
			output := call.result
			if len(output) == 0 {
				// ACP can acknowledge a completed call without repeating its output.
				// Use only the terminal row at the step named by both native hooks.
				if r.Index == nil || *r.Index != i || r.Type != "GENERIC" || r.Source != "MODEL" || r.Status != "DONE" || call.failed || r.Content == "" {
					return nativeTranscript{}, errHistory
				}
				output, _ = json.Marshal(r.Content)
			}
			rows = append(rows, historyRecord{Kind: "result", ID: call.id, Output: output, Failed: call.failed, Time: r.Created})
		}
	}
	if !pendingMatched {
		return nativeTranscript{}, errHistory
	}
	return historySnapshot("agy", prompts, rows, id, c)
}

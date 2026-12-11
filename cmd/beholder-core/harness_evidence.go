package main

import (
	"encoding/json"
	"os"
)

// Approval inputs are observations from the harness. The credential operation
// comes separately from the requester at the normal direct-operation entry.
type nativeApprovalContext struct {
	History        []historyRecord `json:"history,omitempty"`
	Step           *int            `json:"step,omitempty"`
	Result         json.RawMessage `json:"result,omitempty"`
	Failed         bool            `json:"failed,omitempty"`
	TurnID         string          `json:"turn_id,omitempty"`
	StartSource    string          `json:"start_source,omitempty"`
	EventName      string          `json:"event_name"`
	TranscriptPath string          `json:"transcript_path"`
	CWD            string          `json:"cwd"`
	Prompt         string          `json:"prompt"`
	ToolName       string          `json:"tool_name"`
	ToolInput      json.RawMessage `json:"tool_input"`
}

type approvalSource struct {
	reviewOnly bool
	snapshot   nativeTranscript
	stillBound func() bool // called under broker.mu immediately before signing
}

func (r *wireResponse) sourceSnapshot() *nativeTranscript {
	if r.approvalSource == nil {
		return nil
	}
	snapshot := r.approvalSource.snapshot
	snapshot.Data = append([]byte(nil), snapshot.Data...)
	return &snapshot
}

type nativeTranscript struct {
	Format      string `json:"format"`
	Data        []byte `json:"data,omitempty"`
	StreamBytes int64  `json:"stream_bytes,omitempty"`
	FirstStep   int    `json:"first_observed_step,omitempty"`
	file        *os.File
}

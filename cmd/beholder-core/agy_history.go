package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
)

// Hook results need not be repeated in the native transcript. Keep their
// exact bytes in an unlinked session file, and only offsets in memory.
type agySpan struct {
	offset int64
	length int
}
type agyCallReceipt struct {
	id, name                string
	args, result            agySpan
	sawStart, sawEnd, ended bool
	failed                  bool
}

func privateHistoryFile() (*os.File, error) {
	f, err := os.CreateTemp("", "beholder-history-")
	if err == nil {
		if err = os.Remove(f.Name()); err != nil {
			f.Close()
			return nil, err
		}
	}
	return f, err
}
func (s *nativeSession) keepAgyBytes(data []byte) (agySpan, error) {
	if s.receipts == nil {
		var err error
		s.receipts, err = privateHistoryFile()
		if err != nil {
			return agySpan{}, err
		}
	}
	span := agySpan{s.receiptBytes, len(data)}
	n, err := s.receipts.WriteAt(data, span.offset)
	s.receiptBytes += int64(n)
	return span, err
}
func (s *nativeSession) agyBytes(span agySpan) (json.RawMessage, error) {
	p := make([]byte, span.length)
	_, err := s.receipts.ReadAt(p, span.offset)
	return p, err
}
func (s *nativeSession) closeReceipts() {
	if s.receipts != nil {
		s.receipts.Close()
		s.receipts = nil
	}
}

type agyPromptReceipt struct {
	length int
	digest [32]byte
}

func (r agyPromptReceipt) text(row agyTranscriptRow) (string, bool) {
	const prefix = "<USER_REQUEST>\n"
	if len(row.Content) < len(prefix)+r.length {
		return "", false
	}
	text := row.Content[len(prefix) : len(prefix)+r.length]
	return text, row.matchesPrompt(text) && sha256.Sum256([]byte(text)) == r.digest
}
func (s *nativeSession) observeAgyCall(event harnessEvent) bool {
	c := event.Context
	if c.Step == nil || *c.Step < 0 || !safeLabel(event.ToolID) || c.ToolName == "" || !json.Valid(c.ToolInput) {
		return false
	}
	if s.agyCalls == nil {
		s.agyCalls = map[int]*agyCallReceipt{}
	}
	step := *c.Step
	call := s.agyCalls[step]
	if event.Phase == "tool-start" {
		if call != nil {
			// Accept out-of-order PreToolUse arriving after PostToolUse when
			// call identity and arguments match the already-observed receipt.
			if call.sawStart || !call.sawEnd || call.id != event.ToolID || call.name != c.ToolName {
				return false
			}
			savedArgs, err := s.agyBytes(call.args)
			if err != nil || !sameArguments(savedArgs, c.ToolInput) {
				return false
			}
			call.sawStart = true
			return true
		}
		if len(s.agyCalls) >= 1<<20 {
			return false
		}
		args, err := s.keepAgyBytes(c.ToolInput)
		if err != nil {
			return false
		}
		s.agyCalls[step] = &agyCallReceipt{id: event.ToolID, name: c.ToolName, args: args, sawStart: true}
		return true
	}
	if len(c.Result) > 0 && !json.Valid(c.Result) {
		return false
	}
	if call == nil {
		// Accept out-of-order PostToolUse arriving before PreToolUse from the
		// verified hook binary; a subsequent PreToolUse will corroborate args.
		if len(s.agyCalls) >= 1<<20 {
			return false
		}
		args, err := s.keepAgyBytes(c.ToolInput)
		if err != nil {
			return false
		}
		var res agySpan
		if len(c.Result) > 0 {
			res, err = s.keepAgyBytes(c.Result)
			if err != nil {
				return false
			}
		}
		s.agyCalls[step] = &agyCallReceipt{
			id: event.ToolID, name: c.ToolName, args: args, result: res,
			sawEnd: true, ended: true, failed: c.Failed,
		}
		return true
	}
	if call.id != event.ToolID || call.name != c.ToolName || call.sawEnd {
		return false
	}
	args, err := s.agyBytes(call.args)
	if err != nil || !sameArguments(args, c.ToolInput) {
		return false
	}
	if len(c.Result) > 0 {
		call.result, err = s.keepAgyBytes(c.Result)
		if err != nil {
			return false
		}
	}
	call.sawEnd, call.ended, call.failed = true, true, c.Failed
	return true
}

func (s *nativeSession) matchesAgyCommand(row agyTranscriptRow, event nativeApprovalContext) bool {
	if len(row.Calls) == 0 {
		return false
	}
	if len(row.Calls) > 1 && (event.Step == nil || *event.Step <= *row.Index || *event.Step-*row.Index > len(row.Calls)) {
		return false
	}
	var input struct{ CommandLine string }
	if json.Unmarshal(event.ToolInput, &input) != nil || input.CommandLine == "" {
		return false
	}
	matched := false
	for _, plan := range row.Calls {
		if plan.Name != event.ToolName {
			continue
		}
		args, err := json.Marshal(plan.Args)
		if matched || err != nil || !sameArguments(args, event.ToolInput) {
			return false
		}
		matched = true
	}
	if !matched || len(row.Calls) == 1 {
		return matched
	}
	// Parallel non-shell siblings (e.g. update_steps, read_file, call_mcp_tool)
	// cannot spawn shell commands and may still be in flight when run_command
	// starts; reject only if any sibling step is another shell invocation.
	for i := range row.Calls {
		step := *row.Index + 1 + i
		if step != *event.Step {
			sibling := s.agyCalls[step]
			if sibling != nil && sibling.name == event.ToolName {
				return false
			}
		}
	}
	return true
}

// Process one planner group at a time. The planner omits call IDs, so each
// name and argument pair must also match the hook at the native execution step.
type agyProjection struct {
	session *nativeSession
	history *historyEncoder
	planner agyTranscriptRow
}

func (p *agyProjection) groupComplete() bool {
	for _, c := range p.planner.Calls {
		if c.Name != "" {
			return false
		}
	}
	return true
}

// agy can flush a batch's execution rows together. Complete the frozen
// planner group from available managed receipts when its rows still lag,
// allowing non-shell siblings in the current in-flight batch whose hooks
// have not yet arrived.
func (p *agyProjection) finish(next int) error {
	if p.groupComplete() {
		return nil
	}
	if p.planner.Index == nil {
		return errHistory
	}
	batchEnd := *p.planner.Index + len(p.planner.Calls)
	for step := next; step <= batchEnd; step++ {
		if p.session.agyCalls[step] == nil {
			continue
		}
		if err := p.row(step, agyTranscriptRow{}); err != nil {
			return err
		}
		if p.groupComplete() {
			return nil
		}
	}
	for _, remaining := range p.planner.Calls {
		if remaining.Name == "run_command" {
			return errHistory
		}
	}
	return nil
}

func (p *agyProjection) row(i int, r agyTranscriptRow) error {
	if r.Type == "USER_INPUT" || r.Type == "PLANNER_RESPONSE" {
		if !p.groupComplete() {
			return errHistory
		}
		p.planner = agyTranscriptRow{}
	}
	if r.Type == "USER_INPUT" {
		receipt, ok := p.session.agyPrompts[i]
		prompt, match := receipt.text(r)
		if !ok || !match {
			return errHistory
		}
		return p.history.append(historyRecord{Kind: "user", Text: prompt, Time: r.Created}, fmt.Sprintf("agy-step-%d", i))
	}
	if r.Type == "PLANNER_RESPONSE" && r.Source == "MODEL" {
		p.planner = r
		// Matching receipts consumes names in the projection's own copy.
		p.planner.Calls = slices.Clone(r.Calls)
		if r.Content != "" {
			return p.history.append(historyRecord{Kind: "assistant", Text: r.Content, Time: r.Created}, "")
		}
		return nil
	}
	call := p.session.agyCalls[i]
	if call == nil {
		return nil
	}
	args, err := p.session.agyBytes(call.args)
	if err != nil {
		return err
	}
	matched := false
	for j, plan := range p.planner.Calls {
		if plan.Name != call.name {
			continue
		}
		planned, err := json.Marshal(plan.Args)
		if err == nil && sameArguments(planned, args) {
			p.planner.Calls[j].Name = ""
			matched = true
			break
		}
	}
	if !matched {
		return errHistory
	}
	if err = p.history.append(historyRecord{Kind: "call", ID: call.id, Name: call.name, Arguments: args, Time: p.planner.Created}, ""); err != nil {
		return err
	}
	if !call.ended {
		return nil
	}
	var output json.RawMessage
	if call.result.length > 0 {
		output, err = p.session.agyBytes(call.result)
	} else {
		if r.Index == nil || *r.Index != i || r.Type != "GENERIC" || r.Source != "MODEL" || r.Status != "DONE" || call.failed || r.Content == "" {
			return errHistory
		}
		output, err = json.Marshal(r.Content)
	}
	if err != nil {
		return err
	}
	return p.history.append(historyRecord{Kind: "result", ID: call.id, Output: output, Failed: call.failed, Time: r.Created}, "")
}

// Find the latest user turn when attaching to an already-running harness.
// Only subsequent protected receipts are eligible for the normalized history.
func agyObservationStart(f *os.File, size int64) (int64, int, error) {
	offset := size
	var end [1]byte
	if _, err := f.ReadAt(end[:], size-1); err != nil {
		return 0, 0, err
	}
	if end[0] != '\n' {
		offset++
	}
	step := -1
	found, _, err := visitSessionLinesReverse(f, size, size, func(line []byte) (bool, error) {
		offset -= int64(len(line) + 1)
		var row struct {
			Type  string
			Index *int `json:"step_index"`
		}
		if json.Unmarshal(line, &row) != nil || row.Index == nil || *row.Index < 0 {
			return false, errHistory
		}
		if row.Type == "USER_INPUT" {
			step = *row.Index
			return true, nil
		}
		return false, nil
	})
	if err != nil || !found || offset < 0 {
		return 0, 0, errHistory
	}
	return offset, step, nil
}

// The native execution step and task identifier corroborate a foreground
// handoff. A text-only planner reply may follow while the signer still waits.
type agyBackgroundCheck struct {
	session          string
	step             int
	running, replied bool
}

func (b *agyBackgroundCheck) acceptsTailRow(i int, row agyTranscriptRow) bool {
	if row.Type == "USER_INPUT" {
		return false
	}
	if b == nil {
		return row.Type != "PLANNER_RESPONSE"
	}
	if b.running {
		b.replied = i == b.step+1 && row.Type == "PLANNER_RESPONSE" && row.Source == "MODEL" &&
			row.Status == "DONE" && len(row.Calls) == 0 && row.Content != ""
		return b.replied
	}
	if i == b.step && row.Type == "GENERIC" && row.Status == "RUNNING" {
		_, rest, _ := strings.Cut(row.Content, "\n")
		marker, _, _ := strings.Cut(rest, "\n")
		b.running = row.Source == "MODEL" && marker == fmt.Sprintf("Tool is running as a background task with task id: %s/task-%d", b.session, i)
		return b.running
	}
	return row.Type != "PLANNER_RESPONSE"
}

// Recheck only the request already submitted from this command. A handoff
// closes the admission window for subsequent credential operations.
func (store *nativeEvidenceStore) recheckAgyCommand(s *nativeSession, id string, tool *nativeTool, generation uint64, callCount int, ancestry []processIdentity, uid uint32) bool {
	open := s.generation == generation && s.active[id] == tool
	stopped := s.generation == generation+1 && s.agyStoppedAt == s.generation && !s.activeTurn
	if (s.generation != generation && !stopped) || tool.event.Step == nil {
		return false
	}
	call := s.agyCalls[*tool.event.Step]
	if call == nil || call.id != id || call.failed || (!open && !stopped && !call.ended) {
		return false
	}
	background := agyBackgroundCheck{session: s.id, step: *tool.event.Step}
	_, _, step, err := store.readTurn(s, tool.event, uid, nativeTurnRead{prior: &tool.source, background: &background})
	if err != nil || step != tool.step {
		return false
	}
	if open && !background.running {
		return true
	}
	if !background.running || (stopped && !background.replied) || len(s.agyCalls) != callCount {
		return false
	}
	// Also check each intervening parent and executable. An orphaned signer
	// or a replacement process cannot inherit this in-flight authorization.
	for _, original := range ancestry {
		current, err := inspectProcess(original.PID)
		if err != nil || rawProcessRef(current) != rawProcessRef(original) || current.ParentPID != original.ParentPID ||
			current.UID != original.UID || current.RealUID != original.RealUID || original.Path == "" || current.Path != original.Path {
			return false
		}
	}
	return true
}

// Hash exactly the bytes seen by the parser. The bound invocation may gain
// a terminal row while awaiting the model, but cannot silently change turns.
func readAgyTurn(f *os.File, source *nativeFilePrefix, s *nativeSession, e nativeApprovalContext, read nativeTurnRead) (int, error) {
	prior, projection := read.prior, read.projection
	start, first := s.agyOffset, s.agyFirst
	if s.agyFile == nil {
		var err error
		start, first, err = agyObservationStart(f, source.size)
		if err != nil {
			return 0, err
		}
	} else if !os.SameFile(s.agyFile, source.file) {
		return 0, errHistory
	}
	end := source.size
	if prior != nil {
		if !os.SameFile(prior.file, source.file) || end < prior.size {
			return 0, errHistory
		}
		source.size = prior.size
	}
	if start >= source.size {
		return 0, errHistory
	}
	source.start, source.first = start, first
	var raw io.Reader = io.NewSectionReader(f, start, source.size-start)
	anchorHash := sha256.New()
	if a := s.anchor; a != nil {
		if !os.SameFile(a.file, source.file) || a.prefixSize > source.size || a.prefixSize < start {
			return 0, errHistory
		}
		raw = io.MultiReader(io.TeeReader(io.NewSectionReader(f, start, a.prefixSize-start), anchorHash), io.NewSectionReader(f, a.prefixSize, source.size-a.prefixSize))
	}
	digest := sha256.New()
	bounded := &io.LimitedReader{R: raw, N: source.size - start}
	hashed := io.TeeReader(bounded, digest)
	offset, i := start, first
	if a := s.anchor; projection == nil && a != nil {
		// Recheck the original bytes while avoiding repeated JSON decoding
		// of previous, already corroborated turns on every hook.
		if a.turnOffset < start || a.turnOffset >= a.prefixSize {
			return 0, errHistory
		}
		if _, err := io.CopyN(io.Discard, hashed, a.turnOffset-start); err != nil {
			return 0, err
		}
		offset, i = a.turnOffset, a.step
	}
	scanner := newSessionScanner(hashed)
	lineStart := offset
	scanner.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		advance, line, err := bufio.ScanLines(data, atEOF)
		lineStart, offset = offset, offset+int64(advance)
		return advance, line, err
	})
	latest := -1
	prompt := false
	var planner agyTranscriptRow
	hasPlans := false
	for scanner.Scan() {
		var row agyTranscriptRow
		if json.Unmarshal(scanner.Bytes(), &row) != nil || row.Index == nil || *row.Index != i {
			return 0, errHistory
		}
		if latest < 0 && row.Type != "USER_INPUT" {
			return 0, errHistory
		}
		if row.Type == "USER_INPUT" {
			source.turnOffset = lineStart
			latest, prompt, hasPlans = i, row.matchesPrompt(e.Prompt), false
			planner = agyTranscriptRow{}
		}
		if row.Type == "PLANNER_RESPONSE" && row.Source == "MODEL" {
			planner = agyTranscriptRow{Index: row.Index, Calls: row.Calls}
			hasPlans = hasPlans || len(row.Calls) > 0
		}
		if projection != nil {
			if err := projection.row(i, row); err != nil {
				return 0, err
			}
		}
		i++
	}
	copy(source.digest[:], digest.Sum(nil))
	if scanner.Err() != nil || bounded.N != 0 || (prior != nil && prior.digest != source.digest) ||
		(s.anchor != nil && !bytes.Equal(s.anchor.prefixHash[:], anchorHash.Sum(nil))) ||
		latest < 0 || !prompt || (e.EventName == "PreToolUse" && !s.matchesAgyCommand(planner, e)) || (s.agyFile == nil && hasPlans) {
		return 0, errHistory
	}
	if projection != nil {
		if err := projection.finish(i); err != nil || !projection.history.pending || projection.history.lastPrompt != e.Prompt {
			return 0, errHistory
		}
	}
	if end > source.size {
		tail := newSessionScanner(io.NewSectionReader(f, source.size, end-source.size))
		for tail.Scan() {
			var r agyTranscriptRow
			if json.Unmarshal(tail.Bytes(), &r) != nil || r.Index == nil || *r.Index != i || !read.background.acceptsTailRow(i, r) {
				return 0, errHistory
			}
			i++
		}
		if tail.Err() != nil {
			return 0, errHistory
		}
	}
	return latest, nil
}

func (s *nativeTranscript) close() {
	clear(s.Data)
	if s.file != nil {
		s.file.Close()
		s.file = nil
	}
}

func (store *nativeEvidenceStore) captureAgyHistory(s *nativeSession, tool *nativeTool, id string, uid uint32) (nativeTranscript, error) {
	f, err := privateHistoryFile()
	if err != nil {
		return nativeTranscript{}, err
	}
	retained := false
	defer func() {
		if !retained {
			f.Close()
		}
	}()
	writer := bufio.NewWriter(f)
	projection := agyProjection{session: s, history: newHistoryEncoder("agy", id, tool.event, writer)}
	_, _, step, err := store.readTurn(s, tool.event, uid, nativeTurnRead{prior: &tool.source, projection: &projection})
	if err != nil || step != tool.step {
		return nativeTranscript{}, errHistory
	}
	if err := writer.Flush(); err != nil {
		return nativeTranscript{}, err
	}
	n, err := f.Seek(0, io.SeekCurrent)
	if err != nil || n <= 0 {
		return nativeTranscript{}, errHistory
	}
	result := nativeTranscript{Format: "native-history-v1", FirstStep: s.agyFirst}
	if n <= maxNativeSnapshot {
		result.Data = make([]byte, n)
		_, err = f.ReadAt(result.Data, 0)
		return result, err
	}
	result.file, result.StreamBytes, retained = f, n, true
	return result, nil
}

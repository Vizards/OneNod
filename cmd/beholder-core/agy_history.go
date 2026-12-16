package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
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
	for _, plan := range row.Calls {
		if plan.Name != event.ToolName {
			continue
		}
		args, err := json.Marshal(plan.Args)
		if err == nil && sameArguments(args, event.ToolInput) {
			return true
		}
	}
	return false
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
// tolerating parallel sibling calls in the current in-flight batch whose
// hooks have not yet landed. The caller still requires projection.history.pending.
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

// The native execution steps and task identifiers corroborate a foreground
// handoff. A text-only planner reply (and optional manage_task status polls)
// may follow while one or more background commands continue running.
type agyBackgroundCheck struct {
	session          string
	steps            map[int]bool
	allowStatusPoll  bool
	runningSteps     map[int]bool
	running, replied bool
}

func newAgyBackgroundCheck(session string, steps []int, allowStatusPoll bool) agyBackgroundCheck {
	stepSet := make(map[int]bool, len(steps))
	for _, step := range steps {
		stepSet[step] = true
	}
	return agyBackgroundCheck{
		session:         session,
		steps:           stepSet,
		allowStatusPoll: allowStatusPoll,
		runningSteps:    map[int]bool{},
	}
}

func agyBackgroundMarker(session string, step int, row agyTranscriptRow) bool {
	if row.Index == nil || *row.Index != step || row.Type != "GENERIC" || row.Source != "MODEL" || row.Status != "RUNNING" {
		return false
	}
	_, rest, _ := strings.Cut(row.Content, "\n")
	marker, _, _ := strings.Cut(rest, "\n")
	return marker == fmt.Sprintf("Tool is running as a background task with task id: %s/task-%d", session, step)
}

func agyIsStatusPollOnly(row agyTranscriptRow) bool {
	if row.Type != "PLANNER_RESPONSE" || row.Source != "MODEL" || row.Status != "DONE" || len(row.Calls) == 0 {
		return false
	}
	for _, c := range row.Calls {
		if c.Name != "manage_task" {
			return false
		}
	}
	return true
}

func (b *agyBackgroundCheck) acceptsTailRow(i int, row agyTranscriptRow) bool {
	if row.Type == "USER_INPUT" {
		return false
	}
	if b == nil {
		return row.Type != "PLANNER_RESPONSE"
	}
	if b.steps[i] && agyBackgroundMarker(b.session, i, row) {
		b.running = true
		if b.runningSteps == nil {
			b.runningSteps = map[int]bool{}
		}
		b.runningSteps[i] = true
		return true
	}
	if b.running {
		if row.Type == "PLANNER_RESPONSE" {
			if row.Source == "MODEL" && row.Status == "DONE" && len(row.Calls) == 0 && row.Content != "" {
				b.replied = true
				return true
			}
			if b.allowStatusPoll && agyIsStatusPollOnly(row) {
				return true
			}
			return false
		}
		if b.allowStatusPoll {
			return row.Type == "SYSTEM_MESSAGE" || row.Type == "GENERIC"
		}
		return row.Type == "GENERIC"
	}
	return row.Type != "PLANNER_RESPONSE"
}

var inspectProcessFunc = inspectProcess

func verifyProcessAncestry(ancestry []processIdentity) bool {
	for _, original := range ancestry {
		current, err := inspectProcessFunc(original.PID)
		if err != nil || rawProcessRef(current) != rawProcessRef(original) || current.ParentPID != original.ParentPID ||
			current.UID != original.UID || current.RealUID != original.RealUID || original.Path == "" || current.Path != original.Path {
			return false
		}
	}
	return true
}

// Recheck a foreground agy request (single or concurrent candidates) already
// submitted from this turn, including if it transitioned to background while
// awaiting model review.
func (store *nativeEvidenceStore) recheckAgyCommand(s *nativeSession, candidates []agyCandidate, anchor agyCandidate, turnGen uint64, ancestry []processIdentity, uid uint32) bool {
	open := s.turnGeneration == turnGen && s.activeTurn
	stopped := s.turnGeneration == turnGen+1 && s.agyStoppedAt == s.turnGeneration && !s.activeTurn
	if !open && !stopped {
		return false
	}
	steps := make([]int, 0, len(candidates))
	stillActive := false
	for _, cand := range candidates {
		if cand.tool == nil || cand.tool.event.Step == nil {
			continue
		}
		call := s.agyCalls[*cand.tool.event.Step]
		if call == nil || call.id != cand.id || call.failed {
			continue
		}
		if open && s.active[cand.id] == cand.tool {
			stillActive = true
		}
		steps = append(steps, *cand.tool.event.Step)
	}
	if len(steps) == 0 || (open && !stillActive) {
		return false
	}
	background := newAgyBackgroundCheck(s.id, steps, false)
	_, _, step, err := store.readTurn(s, anchor.tool.event, uid, nativeTurnRead{prior: &anchor.tool.source, background: &background})
	if err != nil || step != anchor.tool.step {
		return false
	}
	if open && !background.running {
		return true
	}
	if !background.running || (stopped && !background.replied) {
		return false
	}
	return verifyProcessAncestry(ancestry)
}

// Recheck an ongoing verified background agy command set (single or concurrent
// backgrounded commands) after Stop.
func (store *nativeEvidenceStore) recheckAgyBackground(s *nativeSession, bg *agyBackgroundSet, candidates []agyCandidate, anchor agyCandidate, ancestry []processIdentity, uid uint32) bool {
	if bg == nil || s.agyBackground != bg || len(s.active) != 0 || anchor.tool == nil || anchor.tool.event.Step == nil {
		return false
	}
	steps := make([]int, 0, len(candidates))
	for _, cand := range candidates {
		if cand.tool == nil || cand.tool.event.Step == nil {
			continue
		}
		if bg.tools[cand.id] != cand.tool {
			continue
		}
		call := s.agyCalls[*cand.tool.event.Step]
		if call == nil || call.id != cand.id || call.failed {
			continue
		}
		steps = append(steps, *cand.tool.event.Step)
	}
	if len(steps) == 0 {
		return false
	}
	background := newAgyBackgroundCheck(s.id, steps, true)
	_, _, step, err := store.readTurn(s, anchor.tool.event, uid, nativeTurnRead{prior: &anchor.tool.source, background: &background})
	if err != nil || step != anchor.tool.step || !background.running {
		return false
	}
	return verifyProcessAncestry(ancestry)
}

// Check whether an older active agy run_command step has already settled in the
// native transcript (completed as DONE or handed off to background as RUNNING),
// proving its shell process was spawned before a subsequent PreToolUse opens.
func (store *nativeEvidenceStore) agyStepSettled(s *nativeSession, oldTool *nativeTool, transcriptPath string, uid uint32) bool {
	if oldTool == nil || oldTool.event.Step == nil || s.agyFile == nil {
		return false
	}
	oldStep := *oldTool.event.Step
	rel := filepath.Join(s.id, ".system_generated", "logs", "transcript_full.jsonl")
	if filepath.Join(store.root.Name(), rel) != transcriptPath {
		return false
	}
	for parent := rel; parent != "."; parent = filepath.Dir(parent) {
		info, err := store.root.Lstat(parent)
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			return false
		}
	}
	f, err := store.root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(info, s.agyFile) || info.Size() <= oldTool.source.turnOffset {
		return false
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Uid != uid || stat.Nlink != 1 {
		return false
	}
	start := oldTool.source.turnOffset
	if start < s.agyOffset || start >= info.Size() {
		return false
	}
	scanner := newSessionScanner(io.NewSectionReader(f, start, info.Size()-start))
	for scanner.Scan() {
		var row agyTranscriptRow
		if json.Unmarshal(scanner.Bytes(), &row) != nil || row.Index == nil {
			return false
		}
		if *row.Index < oldStep {
			continue
		}
		if *row.Index > oldStep {
			return false
		}
		if row.Type == "GENERIC" && row.Source == "MODEL" && row.Status == "DONE" {
			return true
		}
		return agyBackgroundMarker(s.id, oldStep, row)
	}
	return false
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

func (store *nativeEvidenceStore) captureAgyHistory(s *nativeSession, tool *nativeTool, id string, uid uint32, background *agyBackgroundCheck) (nativeTranscript, error) {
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
	_, _, step, err := store.readTurn(s, tool.event, uid, nativeTurnRead{prior: &tool.source, projection: &projection, background: background})
	if err != nil || step != tool.step || (background != nil && !background.running) {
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

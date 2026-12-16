package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
)

type nativeRuntimeRule struct {
	path   string
	cdhash string
	isDir  bool
}

type nativeEvidenceStore struct {
	harness  string
	root     *os.Root
	runtimes []nativeRuntimeRule
	sessions map[string]*nativeSession
}

type nativeSession struct {
	agyPrompts     map[int]agyPromptReceipt
	agyFile        os.FileInfo
	agyOffset      int64
	agyFirst       int
	agyStoppedAt   uint64
	agyBackground  *agyBackgroundSet
	receipts       *os.File
	receiptBytes   int64
	agyCalls       map[int]*agyCallReceipt
	prompts        []nativePromptReceipt
	promptBytes    int
	transcriptPath string
	activeTurn     bool
	runtime        processIdentity
	id             string
	conflict       bool
	seen           map[string]bool
	active         map[string]*nativeTool
	anchor         *nativeAnchor
	generation     uint64
	turnGeneration uint64
}
type nativeAnchor struct {
	turnOffset int64
	prefixSize int64
	prefixHash [sha256.Size]byte
	step       int
	prompt     [sha256.Size]byte
	file       os.FileInfo
}
type agyCandidate struct {
	id   string
	tool *nativeTool
}
type agyBackgroundSet struct {
	tools      map[string]*nativeTool
	executions map[string]struct{}
}
type nativeTool struct {
	snapshot  nativeTranscript
	source    nativeFilePrefix
	event     nativeApprovalContext
	opened    time.Time
	step      int
	execution *processIdentity
}

// The binding covers the original file bytes, including fields omitted from model evidence.
type nativeFilePrefix struct {
	turnOffset int64
	start      int64
	first      int
	file       os.FileInfo
	size       int64
	digest     [sha256.Size]byte
}

func newNativeEvidenceStore(harness, root string, registrations []string) (*nativeEvidenceStore, error) {
	if (harness != "agy" && harness != "claude") || !filepath.IsAbs(root) {
		return nil, errors.New("missing native session root or runtime")
	}
	var runtimes []nativeRuntimeRule
	seenByPath := map[string]nativeRuntimeRule{}
	for _, v := range registrations {
		var hash, rawPath string
		if before, after, hasEq := strings.Cut(v, "="); hasEq {
			digest, err := hex.DecodeString(before)
			if err != nil || len(digest) != 20 || !filepath.IsAbs(after) {
				return nil, errors.New("invalid native runtime registration")
			}
			hash = strings.ToLower(before)
			rawPath = after
		} else {
			if !filepath.IsAbs(v) {
				return nil, errors.New("invalid native runtime registration")
			}
			rawPath = v
		}
		resolved, err := filepath.EvalSymlinks(rawPath)
		if err != nil {
			return nil, err
		}
		resolved = filepath.Clean(resolved)
		info, err := os.Stat(resolved)
		if err != nil {
			return nil, err
		}
		if hash != "" && info.IsDir() {
			return nil, errors.New("cdhash runtime pin must reference an executable file")
		}
		rule := nativeRuntimeRule{path: resolved, cdhash: hash, isDir: info.IsDir()}
		if existing, exists := seenByPath[resolved]; exists {
			if existing != rule {
				return nil, errors.New("conflicting native runtime registration")
			}
			continue
		}
		seenByPath[resolved] = rule
		runtimes = append(runtimes, rule)
	}
	dir, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	return &nativeEvidenceStore{harness: harness, root: dir, runtimes: runtimes, sessions: map[string]*nativeSession{}}, nil
}

func (r nativeRuntimeRule) matchesPath(execPath string) bool {
	if execPath == "" {
		return false
	}
	clean := filepath.Clean(execPath)
	if !r.isDir {
		return clean == r.path
	}
	if r.path == string(filepath.Separator) {
		return filepath.IsAbs(clean)
	}
	return strings.HasPrefix(clean, r.path+string(filepath.Separator))
}

func (r nativeRuntimeRule) overlaps(other nativeRuntimeRule) bool {
	if r.path == other.path {
		return true
	}
	if r.isDir && r.matchesPath(other.path) {
		return true
	}
	if other.isDir && other.matchesPath(r.path) {
		return true
	}
	return false
}

func (s *nativeEvidenceStore) matchRuntime(execPath string) (nativeRuntimeRule, bool) {
	if execPath == "" || len(s.runtimes) == 0 {
		return nativeRuntimeRule{}, false
	}
	// Prefer exact file pins over directory prefixes if both are configured.
	var dirMatch *nativeRuntimeRule
	for i := range s.runtimes {
		rule := s.runtimes[i]
		if rule.matchesPath(execPath) {
			if !rule.isDir {
				return rule, true
			}
			if dirMatch == nil || len(rule.path) > len(dirMatch.path) {
				matched := rule
				dirMatch = &matched
			}
		}
	}
	if dirMatch != nil {
		return *dirMatch, true
	}
	return nativeRuntimeRule{}, false
}

func (s *nativeEvidenceStore) runtimeIndex(peer processChain) int {
	for i, node := range peer.Nodes {
		if s.sessions[rawProcessRef(node)] != nil {
			return i
		}
		if _, ok := s.matchRuntime(node.Path); ok {
			return i
		}
	}
	return -1
}

// Maximum inline native evidence in the local Gatekeeper JSON envelope.
// A transcript alone cannot open a tool window or nominate its runtime.
const maxNativeSnapshot = 1024 * 1024

var nativeSessionID = regexp.MustCompile(`^[[:xdigit:]]{8}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{12}$`)

type agyTranscriptRow struct {
	Created                       string `json:"created_at"`
	Index                         *int   `json:"step_index"`
	Type, Source, Status, Content string
	Calls                         []struct {
		Name string
		Args map[string]json.RawMessage
	} `json:"tool_calls"`
}

func (r agyTranscriptRow) matchesPrompt(prompt string) bool {
	expected := "<USER_REQUEST>\n" + prompt + "\n</USER_REQUEST>"
	return r.Source == "USER_EXPLICIT" && r.Status == "DONE" && (r.Content == expected || strings.HasPrefix(r.Content, expected+"\n"))
}

type nativeTurnRead struct {
	prior      *nativeFilePrefix
	projection *agyProjection
	background *agyBackgroundCheck // used only for an already admitted request
}

func (s *nativeEvidenceStore) readTurn(session *nativeSession, e nativeApprovalContext, uid uint32, read nativeTurnRead) ([]byte, *nativeFilePrefix, int, error) {
	prior := read.prior
	id := session.id
	bad := errors.New("turn-unverified")
	if !nativeSessionID.MatchString(id) || e.Prompt == "" || len(e.Prompt) > maximumTransientContextSize || !filepath.IsAbs(e.CWD) {
		return nil, nil, 0, bad
	}
	rel := filepath.Join(id, ".system_generated", "logs", "transcript_full.jsonl")
	if s.harness == "claude" {
		rel, _ = filepath.Rel(s.root.Name(), e.TranscriptPath)
		parts := strings.Split(rel, string(filepath.Separator))
		if !filepath.IsLocal(rel) || len(parts) != 2 || parts[1] != id+".jsonl" || session.transcriptPath != e.TranscriptPath {
			return nil, nil, 0, bad
		}
	}
	if filepath.Join(s.root.Name(), rel) != e.TranscriptPath {
		return nil, nil, 0, bad
	}
	// OpenRoot confines resolution. Reject aliased session and log directories too.
	for parent := rel; parent != "."; parent = filepath.Dir(parent) {
		info, err := s.root.Lstat(parent)
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			return nil, nil, 0, bad
		}
	}
	f, err := s.root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, 0, bad
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || (s.harness == "claude" && info.Size() > maximumRecentEventScanSize) {
		return nil, nil, 0, bad
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Uid != uid || stat.Nlink != 1 {
		return nil, nil, 0, bad
	}
	source := &nativeFilePrefix{file: info, size: info.Size()}
	if s.harness == "agy" {
		step, err := readAgyTurn(f, source, session, e, read)
		return nil, source, step, err
	}
	if prior != nil {
		if !os.SameFile(info, prior.file) || source.size < prior.size {
			return nil, nil, 0, bad
		}
		source.size = prior.size
	}
	// Hash the bound prefix from the same read that supplies the parser.
	input := &io.LimitedReader{R: f, N: info.Size() + 1}
	hash := sha256.New()
	reader := io.MultiReader(io.TeeReader(io.LimitReader(input, source.size), hash), input)
	raw, err := readClaudeRows(reader)
	copy(source.digest[:], hash.Sum(nil))
	if err != nil || input.N != 1 || (prior != nil && prior.digest != source.digest) {
		clear(raw)
		return nil, nil, 0, bad
	}
	step, err := verifyClaudeTranscript(raw, session, e)
	if err != nil {
		clear(raw)
		return nil, nil, 0, err
	}
	return raw, source, step, nil
}

func (b *broker) observeNative(store *nativeEvidenceStore, event harnessEvent, peer processChain) wireResponse {
	r := wireResponse{SchemaVersion: protocolSchemaVersion}
	c := event.Context
	if c == nil || event.Harness != store.harness || !safeJoinKey(event.SessionID) || len(peer.Nodes) < 2 || !filepath.IsAbs(c.CWD) {
		return responseWithError(r, store.harness+"-hook-peer-unverified")
	}
	worker, run := peer.Nodes[0], peer.Nodes[1]
	if worker.Path != b.trustedHookPath || worker.UID != b.allowedUID || run.UID != b.allowedUID || run.RealUID != b.allowedUID ||
		(b.trustMode == "production" && !b.trustedHook.matches(worker.Path)) || !b.processAlive(run) {
		return responseWithError(r, store.harness+"-hook-peer-unverified")
	}
	key := rawProcessRef(run)
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, other := range b.nativeStores {
		if other != store && other.sessions[key] != nil {
			other.sessions[key].conflict = true
			return responseWithError(r, "shared-runtime")
		}
	}
	s := store.sessions[key]
	if s == nil {
		for k, old := range store.sessions {
			if !b.processAlive(old.runtime) {
				old.closeReceipts()
				delete(store.sessions, k)
			}
		}
		recoverPrompt := store.harness == "agy" && event.Phase == "prompt" && c.EventName == "PreInvocation"
		if len(store.sessions) >= 256 || (event.Phase != "session-start" && !recoverPrompt) {
			return responseWithError(r, store.harness+"-session-start-missing")
		}
		s = &nativeSession{runtime: run, id: event.SessionID, transcriptPath: c.TranscriptPath, seen: map[string]bool{}, active: map[string]*nativeTool{}}
		store.sessions[key] = s
	}
	if s.id != event.SessionID || (store.harness == "claude" && s.transcriptPath != c.TranscriptPath) {
		s.conflict = true
	}
	if s.conflict {
		return responseWithError(r, "shared-runtime")
	}
	if store.harness == "agy" && (event.Phase == "tool-start" || event.Phase == "tool-end") {
		if !s.observeAgyCall(event) {
			s.generation++
			s.turnGeneration++
			clear(s.active)
			s.agyBackground = nil
			s.activeTurn = false
			return responseWithError(r, "agy-call-unverified")
		}
		if c.ToolName != store.shellTool() {
			if c.ToolName != "manage_task" {
				s.agyBackground = nil
			}
			r.Accepted = true
			return r
		}
		// If PostToolUse already arrived before PreToolUse for a fast shell command,
		// do not open a stale active window for an already-completed execution.
		if event.Phase == "tool-start" && c.Step != nil && s.agyCalls[*c.Step] != nil && s.agyCalls[*c.Step].ended {
			r.Accepted = true
			return r
		}
	}
	switch event.Phase {
	case "session-start", "prompt":
		if store.harness != "agy" {
			if !s.observeReceiptPrompt(store.harness, event) {
				s.conflict = true
				return responseWithError(r, store.harness+"-submission-unverified")
			}
			break
		}
		_, source, step, err := store.readTurn(s, *c, b.allowedUID, nativeTurnRead{})
		digest := sha256.Sum256([]byte(c.Prompt))
		if err != nil || (s.anchor != nil && (step < s.anchor.step || !os.SameFile(source.file, s.anchor.file) || (step == s.anchor.step && digest != s.anchor.prompt))) {
			s.generation++
			s.turnGeneration++
			clear(s.active)
			s.agyBackground = nil
			s.activeTurn = false
			if s.agyFile == nil {
				s.closeReceipts()
				delete(store.sessions, key)
			}
			return responseWithError(r, store.harness+"-turn-unverified")
		}
		if s.agyPrompts == nil {
			s.agyPrompts = map[int]agyPromptReceipt{}
		}
		if s.agyFile == nil {
			s.agyFile, s.agyOffset, s.agyFirst = source.file, source.start, source.first
		}
		s.activeTurn = true
		s.agyPrompts[step] = agyPromptReceipt{length: len(c.Prompt), digest: digest}
		if s.anchor == nil || step != s.anchor.step {
			s.generation++
			s.turnGeneration++
			clear(s.active)
			s.agyBackground = nil
			s.anchor = &nativeAnchor{step: step, file: source.file, prompt: digest, prefixHash: source.digest, prefixSize: source.size, turnOffset: source.turnOffset}
		}
	case "session-end":
		s.closeReceipts()
		s.prompts = nil
		s.conflict = true
		s.turnGeneration++
		s.agyBackground = nil
		clear(s.active)
	case "turn-end":
		s.generation++
		s.turnGeneration++
		if store.harness == "agy" && s.activeTurn && c.EventName == "Stop" {
			s.agyStoppedAt = s.turnGeneration
			if len(s.active) > 0 {
				moved := map[string]*nativeTool{}
				execs := map[string]struct{}{}
				for id, tool := range s.active {
					if tool != nil && tool.event.Step != nil {
						moved[id] = tool
						if tool.execution != nil {
							execs[rawProcessRef(*tool.execution)] = struct{}{}
						}
					}
				}
				if len(moved) > 0 {
					s.agyBackground = &agyBackgroundSet{tools: moved, executions: execs}
				} else {
					s.agyBackground = nil
				}
			}
		}
		s.activeTurn = false
		clear(s.active)
	case "tool-start":
		if !safeLabel(event.ToolID) || c.ToolName != store.shellTool() || !json.Valid(c.ToolInput) || len(c.ToolInput) > maximumTransientContextSize {
			return responseWithError(r, store.harness+"-tool-unverified")
		}
		s.generation++
		s.agyBackground = nil
		if store.harness == "agy" && len(s.active) > 0 && c.Step != nil {
			// Evict any earlier agy command proven settled (DONE after a dropped
			// PostToolUse, or RUNNING in background with a process already spawned
			// before now) so completed/backgrounded commands do not clutter active candidates.
			now := b.now()
			for oldID, oldTool := range s.active {
				if oldTool != nil && oldTool.event.Step != nil && *oldTool.event.Step < *c.Step &&
					now.After(oldTool.opened) && store.agyStepSettled(s, oldTool, c.TranscriptPath, b.allowedUID) {
					delete(s.active, oldID)
				}
			}
		}
		if _, duplicate := s.active[event.ToolID]; duplicate || len(s.active) >= 16 {
			s.conflict = true
			return responseWithError(r, store.harness+"-tool-capacity")
		}
		// Non-agy harnesses retain single-slot overlap rejection; agy retains
		// concurrent same-task commands as time-compatible candidates (matching Codex v32).
		if store.harness != "agy" && len(s.active) > 0 {
			for id := range s.active {
				s.active[id] = nil
			}
			s.active[event.ToolID] = nil
			return responseWithError(r, store.harness+"-tool-overlap")
		}
		s.active[event.ToolID] = nil
		if store.harness != "agy" {
			if code := s.bindReceiptTool(store.harness, c); code != "" {
				delete(s.active, event.ToolID)
				return responseWithError(r, code)
			}
		}
		if store.harness == "dsh" {
			snapshot, err := dshHistory(s, event.ToolID, *c)
			if err != nil {
				delete(s.active, event.ToolID)
				return responseWithError(r, "dsh-history-unavailable")
			}
			c.History = nil
			s.active[event.ToolID] = &nativeTool{snapshot: snapshot, event: *c, opened: b.now(), step: len(s.prompts) - 1}
			break
		}
		raw, source, step, err := store.readTurn(s, *c, b.allowedUID, nativeTurnRead{})
		defer clear(raw)
		if err != nil || (store.harness == "agy" && (!s.activeTurn || s.anchor == nil || s.anchor.step != step || s.anchor.prompt != sha256.Sum256([]byte(c.Prompt)) || !os.SameFile(source.file, s.anchor.file))) {
			delete(s.active, event.ToolID)
			return responseWithError(r, store.harness+"-turn-unverified")
		}
		var snapshot nativeTranscript
		if store.harness == "claude" {
			var rows []historyRecord
			rows, err = claudeHistory(raw, s)
			if err == nil {
				snapshot, err = historySnapshot("claude", s.prompts, rows, event.ToolID, *c)
			}
		}
		if err != nil {
			delete(s.active, event.ToolID)
			return responseWithError(r, store.harness+"-history-unavailable")
		}
		s.active[event.ToolID] = &nativeTool{snapshot: snapshot, source: *source, event: *c, opened: b.now(), step: step}
	case "tool-end":
		delete(s.active, event.ToolID)
		if s.agyBackground != nil {
			delete(s.agyBackground.tools, event.ToolID)
			if len(s.agyBackground.tools) == 0 {
				s.agyBackground = nil
			}
		}
	default:
		return responseWithError(r, "unsupported-native-event")
	}
	r.Accepted = true
	return r
}

func (b *broker) admitNative(store *nativeEvidenceStore, peer processChain, nonce string, target operationTarget) wireResponse {
	r := wireResponse{SchemaVersion: protocolSchemaVersion, Disposition: "escalate"}
	b.mu.Lock()
	defer b.mu.Unlock()
	idx := store.runtimeIndex(peer)
	if idx < 1 {
		return responseWithError(r, store.harness+"-runtime-unverified")
	}
	runtime, execution := peer.Nodes[idx], peer.Nodes[idx-1]
	rule, matched := store.matchRuntime(runtime.Path)
	verified := matched && verifiedNativeRuntime(store.harness, runtime, rule.cdhash)
	key := rawProcessRef(runtime)
	s := store.sessions[key]
	if s == nil || s.conflict {
		return responseWithError(r, store.harness+"-tool-binding-missing")
	}
	born := time.Unix(int64(execution.StartSeconds), int64(execution.StartMicroseconds)*1000)
	now := b.now()
	var id string
	var tool *nativeTool
	var bg *agyBackgroundSet
	var agyCandidates []agyCandidate
	var agyAnchor agyCandidate
	maxAge := 5 * time.Minute
	if store.harness == "agy" {
		var pool map[string]*nativeTool
		if len(s.active) > 0 {
			pool = s.active
		} else if s.agyBackground != nil && len(s.agyBackground.tools) > 0 {
			bg = s.agyBackground
			pool = bg.tools
			maxAge = 15 * time.Minute
		} else {
			return responseWithError(r, "agy-tool-binding-missing")
		}
		if execution.ParentPID != runtime.PID {
			return responseWithError(r, "agy-execution-unverified")
		}
		for candID, candTool := range pool {
			if candTool == nil || candTool.event.Step == nil {
				continue
			}
			if born.Before(candTool.opened.Truncate(time.Microsecond)) || now.Sub(candTool.opened) > maxAge {
				continue
			}
			agyCandidates = append(agyCandidates, agyCandidate{id: candID, tool: candTool})
		}
		if len(agyCandidates) == 0 {
			return responseWithError(r, "agy-execution-unverified")
		}
		sort.Slice(agyCandidates, func(i, j int) bool {
			if !agyCandidates[i].tool.opened.Equal(agyCandidates[j].tool.opened) {
				return agyCandidates[i].tool.opened.Before(agyCandidates[j].tool.opened)
			}
			si, sj := *agyCandidates[i].tool.event.Step, *agyCandidates[j].tool.event.Step
			if si != sj {
				return si < sj
			}
			return agyCandidates[i].id < agyCandidates[j].id
		})
		agyAnchor = agyCandidates[0]
		for _, cand := range agyCandidates[1:] {
			if cand.tool.source.size > agyAnchor.tool.source.size ||
				(cand.tool.source.size == agyAnchor.tool.source.size && *cand.tool.event.Step > *agyAnchor.tool.event.Step) {
				agyAnchor = cand
			}
		}
		id, tool = agyAnchor.id, agyAnchor.tool
		if bg != nil {
			execRef := rawProcessRef(execution)
			if _, known := bg.executions[execRef]; !known && len(bg.executions) >= len(bg.tools) {
				return responseWithError(r, "agy-execution-unverified")
			}
			if !verifyProcessAncestry(peer.Nodes[:idx+1]) {
				return responseWithError(r, "agy-execution-unverified")
			}
		}
	} else {
		if len(s.active) != 1 {
			return responseWithError(r, store.harness+"-tool-binding-missing")
		}
		for id, tool = range s.active {
		}
		if tool == nil || execution.ParentPID != runtime.PID || born.Before(tool.opened.Truncate(time.Microsecond)) || now.Sub(tool.opened) > maxAge {
			return responseWithError(r, store.harness+"-execution-unverified")
		}
	}
	var snapshot nativeTranscript
	if store.harness == "agy" {
		var bgCheck *agyBackgroundCheck
		if bg != nil {
			steps := make([]int, 0, len(agyCandidates))
			for _, cand := range agyCandidates {
				steps = append(steps, *cand.tool.event.Step)
			}
			check := newAgyBackgroundCheck(s.id, steps, true)
			bgCheck = &check
		}
		var err error
		snapshot, err = store.captureAgyHistory(s, agyAnchor.tool, agyAnchor.id, b.allowedUID, bgCheck)
		if err != nil {
			if bg != nil {
				return responseWithError(r, "agy-tool-binding-missing")
			}
			return responseWithError(r, "agy-history-unavailable")
		}
		execCopy := execution
		if bg != nil {
			if bg.executions == nil {
				bg.executions = map[string]struct{}{}
			}
			bg.executions[rawProcessRef(execution)] = struct{}{}
		} else if len(agyCandidates) == 1 && agyCandidates[0].tool.execution == nil {
			agyCandidates[0].tool.execution = &execCopy
		}
	} else if store.harness == "claude" {
		raw, _, step, err := store.readTurn(s, tool.event, b.allowedUID, nativeTurnRead{prior: &tool.source})
		clear(raw)
		if err != nil || step != tool.step {
			return responseWithError(r, "claude-turn-unverified")
		}
	}
	if store.harness != "agy" {
		snapshot.Format = tool.snapshot.Format
		if len(tool.snapshot.Data) <= maxNativeSnapshot {
			snapshot.Data = bytes.Clone(tool.snapshot.Data)
		} else {
			f, err := privateHistoryFile()
			if err != nil {
				return responseWithError(r, store.harness+"-history-unavailable")
			}
			n, err := f.Write(tool.snapshot.Data)
			if err != nil {
				f.Close()
				return responseWithError(r, store.harness+"-history-unavailable")
			}
			snapshot.file, snapshot.StreamBytes = f, int64(n)
		}
	}
	generation, turnGen := s.generation, s.turnGeneration
	ref := b.keyedRef("nonce", []byte(nonce))
	b.expireLocked(b.now())
	if s.seen[ref] || len(s.seen) >= 4096 {
		snapshot.close()
		return responseWithError(r, "request-replay-or-capacity")
	}
	s.seen[ref] = true
	obs := requestObservation{ThreadID: s.id, Nonce: nonce, Surface: target.Surface, Operation: target.Operation, TargetKind: target.TargetKind, ObservedAt: b.now().UTC().Format(time.RFC3339Nano)}
	envelope := b.baseEnvelope(obs, peer)
	r.Envelope = &envelope
	r.Envelope.Collection.Status = "ready"
	r.Envelope.Collection.ErrorCode = nil
	hostToolName := tool.event.ToolName
	attrResult := "unique"
	bindingMethod := "native-harness-process"
	toolRefMatched := true
	toolUseRef := b.keyedRef("tool-use", []byte(id))
	lateCandidates := 0
	decisionToolInput := append(json.RawMessage(nil), tool.event.ToolInput...)
	if store.harness == "agy" && len(agyCandidates) > 1 {
		captured := make([]capturedExecutionCandidate, 0, len(agyCandidates))
		for _, cand := range agyCandidates {
			captured = append(captured, capturedExecutionCandidate{
				executionCandidateEvidence: executionCandidateEvidence{
					TurnRef:      b.keyedRef("turn", []byte(fmt.Sprintf("%s/%d", s.id, cand.tool.step))),
					ToolUseRef:   b.keyedRef("tool-use", []byte(cand.id)),
					RegisteredAt: cand.tool.opened.UTC(),
				},
				ToolName:  cand.tool.event.ToolName,
				ToolInput: append(json.RawMessage(nil), cand.tool.event.ToolInput...),
			})
		}
		packed, err := json.Marshal(struct {
			Kind        string                       `json:"kind"`
			Scope       string                       `json:"verification_scope"`
			AnchorScope string                       `json:"prompt_anchor_scope"`
			Candidates  []capturedExecutionCandidate `json:"candidates"`
		}{
			Kind:        "concurrent-tool-candidates",
			Scope:       "same-task-observations; exact-causal-tool-unresolved",
			AnchorScope: "earliest-eligible-observation-for-chronology-only",
			Candidates:  captured,
		})
		if err != nil {
			snapshot.close()
			return responseWithError(r, "agy-history-unavailable")
		}
		hostToolName = "concurrent-tool-candidates"
		attrResult = "task-bound-tool-candidates"
		bindingMethod = "process-birth-candidate-set"
		toolRefMatched = false
		toolUseRef = ""
		lateCandidates = len(agyCandidates)
		decisionToolInput = packed
	}
	r.Envelope.Host = hostEvidence{HookEventName: "PreToolUse", ToolName: hostToolName, CodeIdentityVerified: verified, CWDRelation: cwdRelation(tool.event.CWD, peer.Nodes[0].CWD)}
	r.Envelope.Attribution = attributionEvidence{
		Result: attrResult, BindingMethod: bindingMethod,
		SessionCandidateCount: 1, SessionMetadataMatched: true, RuntimeBindingCount: 1,
		ExecutionRootMatched: true, ExecutionRootRequestIndex: idx - 1, RequestNonceFresh: true, ToolRefMatched: toolRefMatched,
		LateBindingCandidateCount: lateCandidates,
		ThreadRef:                 b.keyedRef("thread", []byte(s.id)), TurnRef: b.keyedRef("turn", []byte(fmt.Sprintf("%s/%d", s.id, tool.step))), ToolUseRef: toolUseRef,
		EvidenceKinds: []string{store.harness + "-reported-user-input", "managed-hook", "pid-start", "request-nonce"},
	}
	r.Envelope.Features = buildFeatureManifest(*r.Envelope)
	r.Accepted = true
	r.decisionContext = &transientDecisionContext{Prompt: []byte(tool.event.Prompt), ToolInput: decisionToolInput}
	r.decisionCWD = tool.event.CWD
	r.approvalSource = &approvalSource{snapshot: snapshot, reviewOnly: !verified, stillBound: func() bool {
		if store.sessions[key] != s || s.conflict ||
			!b.processAlive(peer.Nodes[0]) || !b.processAlive(execution) || !b.processAlive(runtime) || b.now().Sub(tool.opened) > maxAge {
			return false
		}
		if verified && !verifiedNativeRuntime(store.harness, runtime, rule.cdhash) {
			return false
		}
		if store.harness == "agy" {
			if bg != nil {
				return store.recheckAgyBackground(s, bg, agyCandidates, agyAnchor, peer.Nodes[:idx+1], b.allowedUID)
			}
			return store.recheckAgyCommand(s, agyCandidates, agyAnchor, turnGen, peer.Nodes[:idx+1], b.allowedUID)
		}
		if s.generation != generation || s.active[id] != tool {
			return false
		}
		if store.harness == "dsh" {
			return true
		}
		data, _, step, err := store.readTurn(s, tool.event, b.allowedUID, nativeTurnRead{prior: &tool.source})
		defer clear(data)
		return err == nil && step == tool.step
	}}
	return r
}

func (s *nativeEvidenceStore) shellTool() string {
	if s.harness == "dsh" {
		return "bash"
	}
	if s.harness == "claude" {
		return "Bash"
	}
	return "run_command"
}

func (b *broker) nativeForPeer(peer processChain) *nativeEvidenceStore {
	b.mu.Lock()
	defer b.mu.Unlock()
	// Select the nearest observed runtime by kernel identity, including nested harnesses.
	for _, node := range peer.Nodes {
		for _, s := range b.nativeStores {
			if s.sessions[rawProcessRef(node)] != nil {
				return s
			}
			if _, ok := s.matchRuntime(node.Path); ok {
				return s
			}
		}
	}
	return nil
}

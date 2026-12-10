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
	"strings"
	"syscall"
	"time"
)

type nativeEvidenceStore struct {
	harness  string
	root     *os.Root
	runtimes map[string]string
	sessions map[string]*nativeSession
}

type nativeSession struct {
	agyPrompts     map[int]string
	agyCalls       map[int]*agyCallReceipt
	historyBytes   int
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
}
type nativeAnchor struct {
	prefixSize int
	prefixHash [sha256.Size]byte
	step       int
	prompt     [sha256.Size]byte
	file       os.FileInfo
}
type nativeTool struct {
	snapshot nativeTranscript
	source   nativeFilePrefix
	event    nativeApprovalContext
	opened   time.Time
	step     int
}

// The binding covers the original file bytes, including fields omitted from model evidence.
type nativeFilePrefix struct {
	file   os.FileInfo
	size   int64
	digest [sha256.Size]byte
}

func newNativeEvidenceStore(harness, root string, registrations []string) (*nativeEvidenceStore, error) {
	if (harness != "agy" && harness != "claude") || !filepath.IsAbs(root) {
		return nil, errors.New("missing native session root or runtime")
	}
	runtimes := map[string]string{}
	for _, v := range registrations {
		hash, path, ok := strings.Cut(v, "=")
		digest, err := hex.DecodeString(hash)
		if !ok || err != nil || len(digest) != 20 || !filepath.IsAbs(path) {
			return nil, errors.New("invalid native runtime registration")
		}
		path, err = filepath.EvalSymlinks(path)
		if err != nil {
			return nil, err
		}
		if old := runtimes[path]; old != "" && old != strings.ToLower(hash) {
			return nil, errors.New("conflicting native runtime registration")
		}
		runtimes[path] = strings.ToLower(hash)
	}
	dir, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	return &nativeEvidenceStore{harness: harness, root: dir, runtimes: runtimes, sessions: map[string]*nativeSession{}}, nil
}
func (s *nativeEvidenceStore) runtimeIndex(peer processChain) int {
	for i, node := range peer.Nodes {
		if s.sessions[rawProcessRef(node)] != nil || s.runtimes[node.Path] != "" {
			return i
		}
	}
	return -1
}

// Bound the normalized evidence that can be sent for approval.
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

// Match the native shell command in the latest planner action to the command observed by PreToolUse.
func agyCommandMatches(row agyTranscriptRow, event nativeApprovalContext) bool {
	var input struct{ CommandLine string }
	if len(row.Calls) != 1 || row.Calls[0].Name != event.ToolName || json.Unmarshal(event.ToolInput, &input) != nil || input.CommandLine == "" {
		return false
	}
	var command string
	return json.Unmarshal(row.Calls[0].Args["CommandLine"], &command) == nil && command == input.CommandLine
}

func (s *nativeEvidenceStore) readTurn(session *nativeSession, e nativeApprovalContext, uid uint32, prior *nativeFilePrefix) ([]byte, *nativeFilePrefix, int, error) {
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
	limit := int64(maxNativeSnapshot)
	if s.harness == "claude" {
		limit = maximumRecentEventScanSize
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limit {
		return nil, nil, 0, bad
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Uid != uid || stat.Nlink != 1 {
		return nil, nil, 0, bad
	}
	source := &nativeFilePrefix{file: info, size: info.Size()}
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
	var raw []byte
	if s.harness == "claude" {
		raw, err = readClaudeRows(reader)
	} else {
		raw, err = io.ReadAll(reader)
	}
	copy(source.digest[:], hash.Sum(nil))
	if err != nil || input.N != 1 || (prior != nil && prior.digest != source.digest) {
		clear(raw)
		return nil, nil, 0, bad
	}
	if s.harness == "claude" {
		step, err := verifyClaudeTranscript(raw, session, e)
		if err != nil {
			clear(raw)
			return nil, nil, 0, err
		}
		return raw, source, step, nil
	}
	latest := -1
	matches := false
	commandMatches := false

	for i, line := range bytes.Split(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n")) {
		var row agyTranscriptRow
		if json.Unmarshal(line, &row) != nil || row.Index == nil || *row.Index != i {
			return nil, nil, 0, bad
		}
		if row.Type == "USER_INPUT" {
			latest = i
			commandMatches = false
			matches = row.matchesPrompt(e.Prompt)
		} else if row.Type == "PLANNER_RESPONSE" && row.Source == "MODEL" {
			commandMatches = agyCommandMatches(row, e)
		}
	}
	if latest < 0 || !matches || (e.EventName == "PreToolUse" && !commandMatches) {
		return nil, nil, 0, bad
	}
	return raw, source, latest, nil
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
				delete(store.sessions, k)
			}
		}
		if len(store.sessions) >= 256 || event.Phase != "session-start" {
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
			s.conflict = true
			return responseWithError(r, "agy-call-unverified")
		}
		if c.ToolName != store.shellTool() {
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
		raw, source, step, err := store.readTurn(s, *c, b.allowedUID, nil)
		defer clear(raw)
		digest := sha256.Sum256([]byte(c.Prompt))
		if err != nil || (s.anchor != nil && (step < s.anchor.step || !s.anchor.matchesPrefix(raw) || !os.SameFile(source.file, s.anchor.file) || (step == s.anchor.step && digest != s.anchor.prompt))) {
			s.generation++
			s.anchor = nil
			clear(s.active)
			return responseWithError(r, store.harness+"-turn-unverified")
		}
		if s.agyPrompts == nil {
			s.agyPrompts = map[int]string{}
		}
		if _, known := s.agyPrompts[step]; !known {
			s.historyBytes += len(c.Prompt)
			if s.historyBytes > maxNativeSnapshot {
				s.conflict = true
				return responseWithError(r, "agy-history-capacity")
			}
		}
		s.agyPrompts[step] = c.Prompt
		if s.anchor == nil || step != s.anchor.step {
			s.generation++
			clear(s.active)
			s.anchor = &nativeAnchor{step: step, file: source.file, prompt: digest, prefixHash: source.digest, prefixSize: len(raw)}
		}
	case "session-end":
		s.prompts = nil
		s.conflict = true
		clear(s.active)
	case "turn-end":
		s.activeTurn = false
		s.generation++
		s.anchor = nil
		clear(s.active)
	case "tool-start":
		if !safeLabel(event.ToolID) || c.ToolName != store.shellTool() || !json.Valid(c.ToolInput) || len(c.ToolInput) > maximumTransientContextSize {
			return responseWithError(r, store.harness+"-tool-unverified")
		}
		s.generation++
		if _, duplicate := s.active[event.ToolID]; duplicate || len(s.active) >= 16 {
			s.conflict = true
			return responseWithError(r, store.harness+"-tool-capacity")
		}
		// An incomplete overlapping observation must also prevent unique attribution.
		if len(s.active) > 0 {
			for id := range s.active {
				s.active[id] = nil
			}
			s.active[event.ToolID] = nil
			return responseWithError(r, store.harness+"-tool-overlap")
		}
		s.active[event.ToolID] = nil
		if store.harness != "agy" {
			if code := s.bindReceiptTool(store.harness, c); code != "" {
				return responseWithError(r, code)
			}
		}
		if store.harness == "dsh" {
			snapshot, err := dshHistory(s, event.ToolID, *c)
			if err != nil {
				return responseWithError(r, "dsh-history-unavailable")
			}
			c.History = nil
			s.active[event.ToolID] = &nativeTool{snapshot: snapshot, event: *c, opened: b.now(), step: len(s.prompts) - 1}
			break
		}
		raw, source, step, err := store.readTurn(s, *c, b.allowedUID, nil)
		defer clear(raw)
		if err != nil || (store.harness == "agy" && (s.anchor == nil || !s.anchor.matchesPrefix(raw) || s.anchor.step != step || s.anchor.prompt != sha256.Sum256([]byte(c.Prompt)) || !os.SameFile(source.file, s.anchor.file))) {
			return responseWithError(r, store.harness+"-turn-unverified")
		}
		var snapshot nativeTranscript
		if store.harness == "agy" {
			snapshot, err = agyHistory(raw, s, event.ToolID, *c)
		} else {
			var rows []historyRecord
			rows, err = claudeHistory(raw, s)
			if err == nil {
				snapshot, err = historySnapshot("claude", s.prompts, rows, event.ToolID, *c)
			}
		}
		if err != nil {
			return responseWithError(r, store.harness+"-history-unavailable")
		}
		s.active[event.ToolID] = &nativeTool{snapshot: snapshot, source: *source, event: *c, opened: b.now(), step: step}
	case "tool-end":
		delete(s.active, event.ToolID)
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
	hash := store.runtimes[runtime.Path]
	verified := hash != "" && verifiedNativeRuntime(store.harness, runtime, hash)
	key := rawProcessRef(runtime)
	s := store.sessions[key]
	if s == nil || s.conflict || len(s.active) != 1 {
		return responseWithError(r, store.harness+"-tool-binding-missing")
	}
	var id string
	var tool *nativeTool
	for id, tool = range s.active {
	}
	born := time.Unix(int64(execution.StartSeconds), int64(execution.StartMicroseconds)*1000)
	if tool == nil || execution.ParentPID != runtime.PID || born.Before(tool.opened.Truncate(time.Microsecond)) || b.now().Sub(tool.opened) > 5*time.Minute {
		return responseWithError(r, store.harness+"-execution-unverified")
	}
	snapshot := nativeTranscript{Format: tool.snapshot.Format, Data: bytes.Clone(tool.snapshot.Data)}
	if store.harness != "dsh" {
		raw, _, step, err := store.readTurn(s, tool.event, b.allowedUID, &tool.source)
		clear(raw)
		if err != nil || step != tool.step {
			clear(snapshot.Data)
			return responseWithError(r, store.harness+"-turn-unverified")
		}
	}
	generation := s.generation
	ref := b.keyedRef("nonce", []byte(nonce))
	b.expireLocked(b.now())
	if s.seen[ref] || len(s.seen) >= 4096 {
		clear(snapshot.Data)
		return responseWithError(r, "request-replay-or-capacity")
	}
	s.seen[ref] = true
	obs := requestObservation{ThreadID: s.id, Nonce: nonce, Surface: target.Surface, Operation: target.Operation, TargetKind: target.TargetKind, ObservedAt: b.now().UTC().Format(time.RFC3339Nano)}
	envelope := b.baseEnvelope(obs, peer)
	r.Envelope = &envelope
	r.Envelope.Collection.Status = "ready"
	r.Envelope.Collection.ErrorCode = nil
	r.Envelope.Host = hostEvidence{HookEventName: "PreToolUse", ToolName: tool.event.ToolName, CodeIdentityVerified: verified, CWDRelation: cwdRelation(tool.event.CWD, peer.Nodes[0].CWD)}
	r.Envelope.Attribution = attributionEvidence{
		Result: "unique", BindingMethod: "native-harness-process",
		SessionCandidateCount: 1, SessionMetadataMatched: true, RuntimeBindingCount: 1,
		ExecutionRootMatched: true, ExecutionRootRequestIndex: idx - 1, RequestNonceFresh: true, ToolRefMatched: true,
		ThreadRef: b.keyedRef("thread", []byte(s.id)), TurnRef: b.keyedRef("turn", []byte(fmt.Sprintf("%s/%d", s.id, tool.step))), ToolUseRef: b.keyedRef("tool-use", []byte(id)),
		EvidenceKinds: []string{store.harness + "-reported-user-input", "managed-hook", "pid-start", "request-nonce"},
	}
	r.Envelope.Features = buildFeatureManifest(*r.Envelope)
	r.Accepted = true
	r.decisionContext = &transientDecisionContext{Prompt: []byte(tool.event.Prompt), ToolInput: append(json.RawMessage(nil), tool.event.ToolInput...)}
	r.decisionCWD = tool.event.CWD
	r.approvalSource = &approvalSource{snapshot: snapshot, reviewOnly: !verified, stillBound: func() bool {
		if store.sessions[key] != s || s.conflict || s.generation != generation || s.active[id] != tool ||
			!b.processAlive(peer.Nodes[0]) || !b.processAlive(execution) || !b.processAlive(runtime) || b.now().Sub(tool.opened) > 5*time.Minute {
			return false
		}
		if verified && !verifiedNativeRuntime(store.harness, runtime, hash) {
			return false
		}
		if store.harness == "dsh" {
			return true
		}
		data, _, n, err := store.readTurn(s, tool.event, b.allowedUID, &tool.source)
		defer clear(data)
		return err == nil && n == tool.step
	}}
	return r
}

func (anchor *nativeAnchor) matchesPrefix(data []byte) bool {
	return len(data) >= anchor.prefixSize && sha256.Sum256(data[:anchor.prefixSize]) == anchor.prefixHash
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
			if s.sessions[rawProcessRef(node)] != nil || s.runtimes[node.Path] != "" {
				return s
			}
		}
	}
	return nil
}

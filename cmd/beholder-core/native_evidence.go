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
	prompts        []claudePromptReceipt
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
	size   int
	digest [sha256.Size]byte
	event  nativeApprovalContext
	opened time.Time
	step   int
	file   os.FileInfo
}

func newNativeEvidenceStore(harness, root string, registrations []string) (*nativeEvidenceStore, error) {
	if (harness != "agy" && harness != "claude") || !filepath.IsAbs(root) || len(registrations) == 0 {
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
		if s.runtimes[node.Path] != "" {
			return i
		}
	}
	return -1
}

// Keep the native snapshot bounded before transporting its original bytes.
// A transcript alone cannot open a tool window or nominate its runtime.
const maxNativeSnapshot = 1024 * 1024

var nativeSessionID = regexp.MustCompile(`^[[:xdigit:]]{8}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{12}$`)

type agyTranscriptRow struct {
	Index                         *int `json:"step_index"`
	Type, Source, Status, Content string
	Calls                         []struct {
		Name string
		Args map[string]json.RawMessage
	} `json:"tool_calls"`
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

func (s *nativeEvidenceStore) readTurn(session *nativeSession, e nativeApprovalContext, uid uint32) ([]byte, os.FileInfo, int, error) {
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
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxNativeSnapshot {
		return nil, nil, 0, bad
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Uid != uid || stat.Nlink != 1 {
		return nil, nil, 0, bad
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxNativeSnapshot+1))
	if err != nil || int64(len(raw)) != info.Size() {
		return nil, nil, 0, bad
	}
	if s.harness == "claude" {
		step, err := verifyClaudeTranscript(raw, session, e)
		if err != nil {
			clear(raw)
			return nil, nil, 0, err
		}
		return raw, info, step, nil
	}
	latest := -1
	matches := false
	commandMatches := false
	expected := "<USER_REQUEST>\n" + e.Prompt + "\n</USER_REQUEST>"
	for i, line := range bytes.Split(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n")) {
		var row agyTranscriptRow
		if json.Unmarshal(line, &row) != nil || row.Index == nil || *row.Index != i {
			return nil, nil, 0, bad
		}
		if row.Type == "USER_INPUT" {
			latest = i
			commandMatches = false
			matches = row.Source == "USER_EXPLICIT" && row.Status == "DONE" && (row.Content == expected || strings.HasPrefix(row.Content, expected+"\n"))
		} else if row.Type == "PLANNER_RESPONSE" && row.Source == "MODEL" {
			commandMatches = agyCommandMatches(row, e)
		}
	}
	if latest < 0 || !matches || (e.EventName == "PreToolUse" && !commandMatches) {
		return nil, nil, 0, bad
	}
	return raw, info, latest, nil
}

func (b *broker) observeNative(store *nativeEvidenceStore, event harnessEvent, peer processChain) wireResponse {
	r := wireResponse{SchemaVersion: protocolSchemaVersion}
	c := event.Context
	if c == nil || event.Harness != store.harness || !nativeSessionID.MatchString(event.SessionID) || len(peer.Nodes) < 2 || store.runtimeIndex(peer) != 1 {
		return responseWithError(r, store.harness+"-hook-peer-unverified")
	}
	worker, run := peer.Nodes[0], peer.Nodes[1]
	if worker.Path != b.trustedHookPath || worker.UID != b.allowedUID || run.UID != b.allowedUID || run.RealUID != b.allowedUID ||
		(b.trustMode == "production" && !b.trustedHook.matches(worker.Path)) || !verifiedNativeRuntime(store.harness, run, store.runtimes[run.Path]) {
		return responseWithError(r, store.harness+"-hook-peer-unverified")
	}
	key := rawProcessRef(run)
	b.mu.Lock()
	defer b.mu.Unlock()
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
	switch event.Phase {
	case "session-start", "prompt":
		if store.harness == "claude" {
			if !s.observeClaudePrompt(event) {
				s.conflict = true
				return responseWithError(r, "claude-submission-unverified")
			}
			break
		}
		raw, info, step, err := store.readTurn(s, *c, b.allowedUID)
		defer clear(raw)
		digest := sha256.Sum256([]byte(c.Prompt))
		if err != nil || (s.anchor != nil && (step < s.anchor.step || !s.anchor.matchesPrefix(raw) || !os.SameFile(info, s.anchor.file) || (step == s.anchor.step && digest != s.anchor.prompt))) {
			s.generation++
			s.anchor = nil
			clear(s.active)
			return responseWithError(r, store.harness+"-turn-unverified")
		}
		if s.anchor == nil || step != s.anchor.step {
			s.generation++
			clear(s.active)
			s.anchor = &nativeAnchor{step: step, file: info, prompt: digest, prefixHash: sha256.Sum256(raw), prefixSize: len(raw)}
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
		if store.harness == "claude" {
			if code := s.bindClaudeTool(c); code != "" {
				return responseWithError(r, code)
			}
		}
		raw, info, step, err := store.readTurn(s, *c, b.allowedUID)
		defer clear(raw)
		if err != nil || (store.harness == "agy" && (s.anchor == nil || !s.anchor.matchesPrefix(raw) || s.anchor.step != step || s.anchor.prompt != sha256.Sum256([]byte(c.Prompt)) || !os.SameFile(info, s.anchor.file))) {
			return responseWithError(r, store.harness+"-turn-unverified")
		}
		s.active[event.ToolID] = &nativeTool{size: len(raw), digest: sha256.Sum256(raw), event: *c, opened: b.now(), step: step, file: info}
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
	idx := store.runtimeIndex(peer)
	if idx < 1 {
		return responseWithError(r, store.harness+"-runtime-unverified")
	}
	runtime, execution := peer.Nodes[idx], peer.Nodes[idx-1]
	if !verifiedNativeRuntime(store.harness, runtime, store.runtimes[runtime.Path]) {
		return responseWithError(r, store.harness+"-runtime-unverified")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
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
	raw, info, step, err := store.readTurn(s, tool.event, b.allowedUID)
	if err != nil || step != tool.step || !os.SameFile(info, tool.file) || len(raw) < tool.size || sha256.Sum256(raw[:tool.size]) != tool.digest {
		clear(raw)
		return responseWithError(r, store.harness+"-turn-unverified")
	}
	raw = raw[:tool.size]
	generation := s.generation
	ref := b.keyedRef("nonce", []byte(nonce))
	b.expireLocked(b.now())
	if s.seen[ref] || len(s.seen) >= 4096 {
		return responseWithError(r, "request-replay-or-capacity")
	}
	s.seen[ref] = true
	obs := requestObservation{ThreadID: s.id, Nonce: nonce, Surface: target.Surface, Operation: target.Operation, TargetKind: target.TargetKind, ObservedAt: b.now().UTC().Format(time.RFC3339Nano)}
	envelope := b.baseEnvelope(obs, peer)
	r.Envelope = &envelope
	r.Envelope.Collection.Status = "ready"
	r.Envelope.Collection.ErrorCode = nil
	r.Envelope.Host = hostEvidence{HookEventName: "PreToolUse", ToolName: tool.event.ToolName, CodeIdentityVerified: b.trustMode == "production", CWDRelation: cwdRelation(tool.event.CWD, peer.Nodes[0].CWD)}
	r.Envelope.Attribution = attributionEvidence{
		Result: "unique", BindingMethod: "native-harness-process",
		SessionCandidateCount: 1, SessionMetadataMatched: true, RuntimeBindingCount: 1,
		ExecutionRootMatched: true, ExecutionRootRequestIndex: idx - 1, RequestNonceFresh: true, ToolRefMatched: true,
		ThreadRef: b.keyedRef("thread", []byte(s.id)), TurnRef: b.keyedRef("turn", []byte(fmt.Sprintf("%s/%d", s.id, step))), ToolUseRef: b.keyedRef("tool-use", []byte(id)),
		EvidenceKinds: []string{store.harness + "-explicit-user-input", "managed-hook", "pid-start", "request-nonce"},
	}
	r.Envelope.Features = buildFeatureManifest(*r.Envelope)
	r.Accepted = true
	r.decisionContext = &transientDecisionContext{Prompt: []byte(tool.event.Prompt), ToolInput: append(json.RawMessage(nil), tool.event.ToolInput...)}
	r.decisionCWD = tool.event.CWD
	snapshot := nativeTranscript{Format: "agy-session-jsonl", Data: raw}
	if store.harness == "claude" {
		snapshot, err = claudeReceiptSnapshot(s, id, tool.event)
		clear(raw)
		if err != nil {
			r.clearTransient()
			return responseWithError(wireResponse{SchemaVersion: protocolSchemaVersion, Disposition: "escalate"}, "claude-snapshot-unavailable")
		}
	}
	r.approvalSource = &approvalSource{snapshot: snapshot, stillBound: func() bool {
		if store.sessions[key] != s || s.conflict || s.generation != generation || s.active[id] != tool ||
			!b.processAlive(peer.Nodes[0]) || !b.processAlive(execution) || !b.processAlive(runtime) || b.now().Sub(tool.opened) > 5*time.Minute {
			return false
		}
		data, f, n, err := store.readTurn(s, tool.event, b.allowedUID)
		defer clear(data)
		return err == nil && n == step && os.SameFile(info, f) && len(data) >= tool.size && sha256.Sum256(data[:tool.size]) == tool.digest
	}}
	return r
}

func (anchor *nativeAnchor) matchesPrefix(data []byte) bool {
	return len(data) >= anchor.prefixSize && sha256.Sum256(data[:anchor.prefixSize]) == anchor.prefixHash
}

func (s *nativeEvidenceStore) shellTool() string {
	if s.harness == "claude" {
		return "Bash"
	}
	return "run_command"
}

func (b *broker) nativeForPeer(peer processChain) *nativeEvidenceStore {
	// The nearest registered runtime wins, including when harnesses are nested.
	for _, node := range peer.Nodes {
		for _, s := range b.nativeStores {
			if _, ok := s.runtimes[node.Path]; ok {
				return s
			}
		}
	}
	return nil
}

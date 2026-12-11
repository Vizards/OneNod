package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

type harnessEvent struct {
	Context   *nativeApprovalContext `json:"context,omitempty"`
	Harness   string                 `json:"harness"`
	Phase     string                 `json:"phase"`
	SessionID string                 `json:"session_id"`
	ToolID    string                 `json:"tool_id,omitempty"`
}

type harnessMatch struct {
	Harness    string `json:"harness"`
	SessionRef string `json:"session_ref"`
	RuntimeRef string `json:"runtime_ref"`
}

type harnessSession struct {
	runtime  processIdentity
	session  string
	conflict bool
	tools    map[string]time.Time
}

type harnessFixture struct {
	worker   string
	runtimes map[string]string
	mu       sync.Mutex
	sessions map[string]*harnessSession
}

func fixtureExecutable(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", errors.New("fixture executable must be absolute")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return "", errors.New("invalid fixture executable")
	}
	return resolved, nil
}

func serveHarnessFixture(socket, worker string, registrations []string) error {
	worker, err := fixtureExecutable(worker)
	if err != nil {
		return err
	}
	if len(registrations) == 0 {
		return errors.New("missing fixture runtime")
	}
	runtimes := make(map[string]string)
	for _, registration := range registrations {
		harness, path, ok := strings.Cut(registration, "=")
		if !ok || (harness != "codex" && harness != "agy" && harness != "claude") {
			return errors.New("expected codex=path, agy=path or claude=path")
		}
		resolved, err := fixtureExecutable(path)
		if err != nil {
			return err
		}
		if prior := runtimes[resolved]; prior != "" && prior != harness {
			return errors.New("conflicting fixture runtime")
		}
		runtimes[resolved] = harness
	}
	core, err := newBroker(filepath.Dir(socket), "fixture", "", "", 30*time.Second)
	if err != nil {
		return err
	}
	defer core.close()
	core.harnessFixture = &harnessFixture{worker: worker, runtimes: runtimes, sessions: map[string]*harnessSession{}}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return serveBrokerDaemon(ctx, socket, core, nil)
}

// The fixture owns a separate socket and only understands these two messages.
// A probe has no fields with which to select a session, tool or directory.
func (f *harnessFixture) handle(conn *net.UnixConn, peer processChain) (string, error) {
	var request struct {
		Version int           `json:"schema_version"`
		Kind    string        `json:"kind"`
		Event   *harnessEvent `json:"harness_event,omitempty"`
	}
	decoder := json.NewDecoder(io.LimitReader(conn, 4096))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&request) != nil || request.Version != protocolSchemaVersion ||
		(request.Event != nil && request.Event.Context != nil) || (request.Kind != "harness-probe" && request.Kind != "harness-hook") ||
		((request.Event != nil) != (request.Kind == "harness-hook")) {
		return "", errors.New("invalid fixture request")
	}
	response := wireResponse{SchemaVersion: protocolSchemaVersion, Disposition: "observation-only"}
	match, code := f.observe(peer, request.Event)
	if code != "" {
		response.ErrorCode = &code
	} else {
		response.Accepted = true
		response.HarnessMatch = match
	}
	return request.Kind, json.NewEncoder(conn).Encode(response)
}

func fixtureRef(kind, value string) string {
	digest := sha256.Sum256([]byte(kind + "\x00" + value))
	return kind + "-" + hex.EncodeToString(digest[:8])
}

func (f *harnessFixture) observe(peer processChain, event *harnessEvent) (*harnessMatch, string) {
	if len(peer.Nodes) == 0 || (event != nil && peer.Nodes[0].Path != f.worker) {
		return nil, "unrecognized-hook"
	}
	// Stop at the nearest runtime instance, even when it has no observation.
	// A launcher or another session's runtime further up the chain cannot supply one.
	var runtime processIdentity
	for _, node := range peer.Nodes {
		if f.runtimes[node.Path] != "" {
			runtime = node
			break
		}
	}
	if runtime.PID == 0 || !kernelProcessAlive(runtime) {
		return nil, "runtime-unobserved"
	}
	key := rawProcessRef(runtime)
	f.mu.Lock()
	defer f.mu.Unlock()
	session := f.sessions[key]
	if event != nil {
		if event.Harness != f.runtimes[runtime.Path] || !safeJoinKey(event.SessionID) {
			return nil, "invalid-harness-event"
		}
		switch event.Phase {
		case "tool-start", "tool-end":
			if !safeJoinKey(event.ToolID) && !safeLabel(event.ToolID) {
				return nil, "missing-tool-id"
			}
		case "session-start", "prompt", "turn-end", "session-end":
			if event.ToolID != "" {
				return nil, "unexpected-tool-id"
			}
		default:
			return nil, "invalid-harness-event"
		}
		if session == nil {
			for ref, entry := range f.sessions {
				if !kernelProcessAlive(entry.runtime) {
					delete(f.sessions, ref)
				}
			}
			if len(f.sessions) >= 256 {
				return nil, "fixture-capacity"
			}
			session = &harnessSession{runtime: runtime, session: event.SessionID, tools: map[string]time.Time{}}
			f.sessions[key] = session
		}
		if session.session != event.SessionID {
			session.conflict = true
		}
	}
	if session == nil {
		return nil, "session-unobserved"
	}
	if session.conflict {
		return nil, "shared-runtime"
	}
	now := time.Now()
	for id, expires := range session.tools {
		if !now.Before(expires) {
			delete(session.tools, id)
		}
	}
	if event != nil {
		switch event.Phase {
		case "tool-start":
			if len(session.tools) >= 64 {
				session.conflict = true
				return nil, "fixture-capacity"
			}
			session.tools[event.ToolID] = now.Add(5 * time.Minute)
		case "tool-end":
			delete(session.tools, event.ToolID)
		case "turn-end", "session-end":
			clear(session.tools)
		}
	} else if len(session.tools) == 0 {
		return nil, "no-active-tool"
	}
	return &harnessMatch{Harness: f.runtimes[runtime.Path], SessionRef: fixtureRef("session", session.session), RuntimeRef: fixtureRef("runtime", key)}, ""
}

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
)

func TestProviderModelMetadataDoesNotGateDecisions(t *testing.T) {
	viewer := filepath.Join(t.TempDir(), "beholder-evidence")
	if output, err := exec.Command("go", "build", "-o", viewer, "./tools/evidence-viewer").CombinedOutput(); err != nil {
		t.Fatalf("build evidence viewer: %v %s", err, output)
	}
	for _, retrieval := range []bool{false, true} {
		profile := "compact"
		if retrieval {
			profile = "retrieval"
		}
		for _, metadata := range []struct {
			name  string
			value json.RawMessage
		}{
			{"resolved-alias", json.RawMessage(`"deepseek-v4.1-flash"`)},
			{"different-name", json.RawMessage(`"provider-model-label"`)},
			{"omitted", nil},
			{"empty", json.RawMessage(`""`)},
			{"null", json.RawMessage(`null`)},
			{"non-string", json.RawMessage(`{"name":"provider-model-label"}`)},
		} {
			for _, decision := range []string{"allow", "escalate"} {
				t.Run(profile+"/"+metadata.name+"/"+decision, func(t *testing.T) {
					config := validTestConfig()
					request := liveRequestFixture(writeSessionFixture(t, []map[string]any{
						messageFixture("user", "", "Current human request: read the match fixture."),
					}))
					if retrieval {
						config = validRetrievalTestConfig()
						request = retrievalFixtureRequest(t)
					}
					var calls atomic.Int32
					server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						calls.Add(1)
						var input struct {
							Thinking struct{ Type string } `json:"thinking"`
							Model    string                `json:"model"`
							Messages []json.RawMessage     `json:"messages"`
						}
						if err := json.NewDecoder(r.Body).Decode(&input); err != nil || input.Model != config.Model.PrimaryID || input.Thinking.Type != "disabled" {
							t.Errorf("configured request model changed: %+v, %v", input, err)
							w.WriteHeader(http.StatusBadRequest)
							return
						}
						finish := "stop"
						content, _ := json.Marshal(map[string]string{"decision": decision, "reason": "Fixture decision."})
						message := map[string]any{"role": "assistant", "content": string(content)}
						if retrieval && len(input.Messages) == 2 {
							finish, message = "tool_calls", retrievalCallsMessage("read")
						}
						reply := map[string]any{"choices": []any{map[string]any{"finish_reason": finish, "message": message}}}
						if metadata.value != nil {
							reply["model"] = metadata.value
						}
						w.Header().Set("Content-Type", "application/json")
						_ = json.NewEncoder(w).Encode(reply)
					}))
					defer server.Close()
					service, err := newGatekeeperService(config, confirmedConfigSHA256, []byte("fixture-gatekeeper-key-1234567890"), nil, nil, testEvidenceStore(t))
					if err != nil {
						t.Fatal(err)
					}
					defer service.close()
					service.endpoint = server.URL
					request.Mode = "authoritative"
					result := decisionOverSocket(t, service, request)
					service.jobs.Wait()
					wantCalls := int32(1)
					if retrieval {
						wantCalls = 2
					}
					if calls.Load() != wantCalls {
						t.Fatalf("expected %d decision rounds, got %d", wantCalls, calls.Load())
					}
					if result.ErrorCode != nil || !result.ModelUsed || result.Decision != decision {
						t.Fatalf("model metadata changed the decision: %+v", result)
					}
					bundle, err := service.evidence.findBundleLocked(request.RequestID)
					if err != nil {
						t.Fatal(err)
					}
					encoded, err := os.ReadFile(filepath.Join(bundle, evidenceResponseName))
					var evidence modelResponseEvidence
					if err != nil || json.Unmarshal(encoded, &evidence) != nil || evidence.ParserError != nil ||
						!evidence.ModelUsed || evidence.Decision != decision {
						t.Fatalf("decision failed: %+v, %v", evidence, err)
					}
					if retrieval && (evidence.ModelRounds != 2 || evidence.ToolCalls != 2) {
						t.Fatalf("unexpected retrieval activity: %d rounds, %d tool calls", evidence.ModelRounds, evidence.ToolCalls)
					}
					var body map[string]json.RawMessage
					if err := json.Unmarshal(evidence.Body, &body); err != nil {
						t.Fatal(err)
					}
					value, present := body["model"]
					var actual, expected any
					_ = json.Unmarshal(value, &actual)
					_ = json.Unmarshal(metadata.value, &expected)
					if present != (metadata.value != nil) || !reflect.DeepEqual(actual, expected) {
						t.Fatalf("provider metadata was changed in evidence: %s", value)
					}
					if retrieval {
						if output, err := exec.Command(viewer, "--root", service.evidence.root, "verify", request.RequestID).CombinedOutput(); err != nil {
							t.Fatalf("evidence viewer rejected provider metadata: %v %s", err, output)
						}
					}
				})
			}
		}
	}
}

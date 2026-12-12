package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Vizards/OneNod/cmd/may/internal/maccheck"
)

const systemCheckUsage = `usage: may [global flags] system-auth check

Check one encrypted challenge with a fresh OneNod approval on macOS.
This diagnostic does not read passwords, authenticate another app or grant privileges.`

type systemCheckRequest struct {
	Action         string            `json:"action"`
	Client         clientObservation `json:"client"`
	IdempotencyKey string            `json:"idempotency_key"`
	PublicKey      string            `json:"public_key"`
}

type systemCheckResult struct {
	Outcome string `json:"outcome"`
	Proof   string `json:"proof,omitempty"`
}

func runSystemCheck(args []string, config cliConfig, deps dependencies) error {
	if len(args) != 1 || args[0] != "check" {
		return errors.New(systemCheckUsage)
	}
	parent := os.Getppid()
	caller := callingApplicationContext(config, deps)
	defer caller.Evidence.close()
	if parent <= 1 || caller.Observation.Source != "process-ancestry" ||
		caller.Observation.Identity.Assurance != applicationAssuranceVerified ||
		caller.Observation.Identity.Platform != "macos" {
		return errors.New("Mac checks require a verified calling application")
	}
	credential, err := deps.keychain.Load()
	if err != nil {
		return err
	}
	manual, err := manualLocalFallbackForRequester(config.origin, credential)
	if err != nil {
		return err
	}
	if manual {
		return errors.New("Mac checks are unavailable in manual local fallback mode")
	}
	client, err := newAPIClient(config.origin, credential, deps.httpClient)
	if err != nil {
		return err
	}
	key, err := maccheck.New()
	if err != nil {
		return err
	}
	defer key.Close()
	id, err := newUUIDv7(time.Now())
	if err != nil {
		return err
	}
	request := systemCheckRequest{
		Action: "system.auth.check", Client: caller.Observation,
		IdempotencyKey: id, PublicKey: key.PublicKey(),
	}
	body, err := canonicalJSON(request)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var created requestStatusResponse
	if err := client.doApplicationJSON(ctx, http.MethodPost, "/v1/requests", request, &created, caller); err != nil {
		return fmt.Errorf("create Mac check: %w", err)
	}
	if !uuidPattern.MatchString(created.RequestID) || !validPollingCapability(created.PollToken) ||
		created.Status != "pending" || created.AuthorizationSource != "pending" {
		return errors.New("gateway did not return a fresh pending Mac check")
	}
	path := "/v1/requests/" + created.RequestID
	code := strings.ToUpper(created.RequestID[:8])
	fmt.Fprintf(deps.stderr, "Mac check %s is waiting for one Passkey approval. No passwords or system privileges.\n", code)
	// Only a pending or unclaimed approval can be cancelled. Once a claim is
	// attempted there is no automatic replay, even on a lost response.
	cancelPending := true
	defer func() {
		if !cancelPending {
			return
		}
		cancelCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = client.doCapabilityJSON(cancelCtx, http.MethodPost, path+"/check-result",
			systemCheckResult{Outcome: "cancelled"}, nil, created.PollToken)
	}()
	wait, endWait, err := approvalWaitContextFrom(ctx, created.ExpiresAt, config.timeout)
	if err != nil {
		return err
	}
	defer endWait()
	var deadline time.Time
	status, err := pollStatus(wait, config.pollInterval, func() (string, error) {
		if !key.Active() {
			return "", errors.New("Mac check session changed")
		}
		if os.Getppid() != parent {
			return "", errors.New("Mac check caller exited")
		}
		var current requestStatusResponse
		if err := client.doPollingJSON(wait, path+"/status", created.PollToken, &current); err != nil {
			return "", err
		}
		if current.RequestID != created.RequestID {
			return "", errors.New("Mac check request changed")
		}
		switch current.Status {
		case "approved":
			if current.AuthorizationSource != "pwa-interactive" {
				return "", errors.New("Mac check requires an interactive approval")
			}
			until, parseErr := time.Parse(time.RFC3339Nano, current.AuthorizedUntil)
			if parseErr != nil {
				return "", errors.New("invalid Mac check approval deadline")
			}
			deadline = until
		case "pending":
		case "rejected", "expired", "error":
			cancelPending = false
		default:
			return "", errors.New("unexpected Mac check status")
		}
		return current.Status, nil
	})
	if err != nil {
		if ctx.Err() != nil {
			return errors.New("Mac check cancelled")
		}
		return err
	}
	unchanged := func() bool {
		current := callingApplicationContext(config, deps)
		defer current.Evidence.close()
		return os.Getppid() == parent && current.Observation == caller.Observation
	}
	if status != "approved" || !unchanged() || !key.Active() || !deadline.After(time.Now()) || ctx.Err() != nil {
		return errors.New("Mac check approval or caller is no longer valid")
	}
	execute, endExecution := context.WithDeadline(ctx, deadline)
	defer endExecution()
	var challenge maccheck.Challenge
	cancelPending = false
	if err = client.doCapabilityJSON(execute, http.MethodPost, path+"/consume", consumeRequest{}, &challenge, created.PollToken); err != nil {
		return fmt.Errorf("Mac check claim unconfirmed. Check Activity before starting another request: %w", err)
	}
	result := systemCheckResult{Outcome: "failed"}
	if unchanged() && execute.Err() == nil {
		if proof, answerErr := key.Answer(created.RequestID, credential.DeviceID, body, challenge); answerErr == nil && os.Getppid() == parent {
			result = systemCheckResult{Outcome: "answered", Proof: proof}
		}
	}
	var final requestStatusResponse
	err = client.doCapabilityJSON(execute, http.MethodPost, path+"/check-result", result, &final, created.PollToken)
	if err != nil || final.RequestID != created.RequestID {
		return errors.New("Mac check result unknown. Check Activity before starting another request")
	}
	if result.Outcome != "answered" || final.Status != "consumed" {
		return errors.New("Mac check failed")
	}
	_, err = fmt.Fprintf(deps.stdout, "Mac check %s verified. No system authentication or privileges granted.\n", code)
	return err
}

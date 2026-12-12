package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

const systemAuthUsage = `usage: may [global flags] system-auth <subcommand> [options]

Subcommands:
  check                                   Run a one-time encrypted Mac diagnostic check
  status                                  Inspect local OneNodSystemAuth.app, Accessibility, and SE key status
  seal [--title TITLE]                    Seal this Mac's login password with Secure Enclave into 1Password Agent Vault
  dialog [--item ID] [--reason-contains S] [--timeout 30s]
                                          Approve and complete an active macOS LocalAuthentication dialog via OneNod
  sudo [--item ID] -- <command...>        Run sudo -A with OneNod phone approval and Secure Enclave unsealing
  sudo-askpass                            Internal SUDO_ASKPASS entrypoint (invoked by sudo -A)
  browser-approve                         Request one-time Passkey approval for a browser action via stdin/stdout JSON`

const (
	defaultSystemAuthFieldID = "sealed_envelope"
	defaultSystemAuthQuery   = "OneNod System Auth"
)

type systemAuthDialogTarget struct {
	Initiator          string `json:"initiator"`
	InitiatorSigningID string `json:"initiator_signing_id,omitempty"`
	InitiatorTeamID    string `json:"initiator_team_id,omitempty"`
	InitiatorVerified  *bool  `json:"initiator_verified,omitempty"`
	Kind               string `json:"kind"`
	Reason             string `json:"reason"`
	ScopeSummary       string `json:"scope_summary,omitempty"`
}

type systemAuthSudoTarget struct {
	Command    string `json:"command"`
	Cwd        string `json:"cwd,omitempty"`
	Kind       string `json:"kind"`
	TargetUser string `json:"target_user,omitempty"`
}

type systemAuthBrowserActionTarget struct {
	ActionLabel       string `json:"action_label"`
	InputsSummary     string `json:"inputs_summary,omitempty"`
	Kind              string `json:"kind"`
	OAuthClient       string `json:"oauth_client,omitempty"`
	OAuthRedirectHost string `json:"oauth_redirect_host,omitempty"`
	OAuthScopes       string `json:"oauth_scopes,omitempty"`
	Origin            string `json:"origin"`
	PageSummary       string `json:"page_summary,omitempty"`
	PageTitle         string `json:"page_title"`
	Path              string `json:"path"`
}

type systemAuthCreateRequest struct {
	Action          string            `json:"action"`
	Client          clientObservation `json:"client"`
	ExpectedVersion int64             `json:"expected_version,omitempty"`
	FieldID         string            `json:"field_id,omitempty"`
	IdempotencyKey  string            `json:"idempotency_key"`
	ItemID          string            `json:"item_id,omitempty"`
	Target          any               `json:"target"`
}

type systemAuthResultRequest struct {
	Detail  string `json:"detail,omitempty"`
	Outcome string `json:"outcome"`
}

type helperDialogEvent struct {
	CallerPID          int    `json:"caller_pid"`
	DialogClosed       bool   `json:"dialog_closed"`
	Error              string `json:"error"`
	Event              string `json:"event"`
	Initiator          string `json:"initiator"`
	InitiatorSigningID string `json:"initiator_signing_id"`
	InitiatorTeamID    string `json:"initiator_team_id"`
	InitiatorVerified  *bool  `json:"initiator_verified"`
	OK                 bool   `json:"ok"`
	Reason             string `json:"reason"`
	ScopeSummary       string `json:"scope_summary"`
	SubmitAXError      int    `json:"submit_ax_error"`
}

func runSystemAuth(args []string, config cliConfig, deps dependencies) error {
	if len(args) == 0 {
		return errors.New(systemAuthUsage)
	}
	switch args[0] {
	case "check":
		return runSystemCheck(args, config, deps)
	case "status":
		return runSystemAuthStatus(args[1:], deps)
	case "seal":
		return runSystemAuthSeal(args[1:], config, deps)
	case "dialog":
		return runSystemAuthDialog(args[1:], config, deps)
	case "sudo":
		return runSystemAuthSudo(args[1:], config, deps)
	case "sudo-askpass":
		return runSystemAuthSudoAskpass(args[1:], config, deps)
	case "browser-approve":
		return runSystemAuthBrowserApprove(args[1:], config, deps)
	default:
		return fmt.Errorf("unknown system-auth subcommand %q\n\n%s", args[0], systemAuthUsage)
	}
}

func systemAuthAppPath() (string, error) {
	if override := strings.TrimSpace(os.Getenv("ONENOD_SYSTEM_AUTH_APP")); override != "" {
		return override, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".onenod", "system-auth", "OneNodSystemAuth.app"), nil
}

func systemAuthBinaryPath() (string, error) {
	appPath, err := systemAuthAppPath()
	if err != nil {
		return "", err
	}
	bin := filepath.Join(appPath, "Contents", "MacOS", "OneNodSystemAuth")
	if _, err := os.Stat(bin); err != nil {
		return "", fmt.Errorf("OneNodSystemAuth.app is not installed at %s (build it with scripts/macos/build-system-auth-app.sh)", appPath)
	}
	return bin, nil
}

func runSystemAuthStatus(args []string, deps dependencies) error {
	if runtime.GOOS != "darwin" {
		return errors.New("system-auth is only supported on macOS")
	}
	if len(args) != 0 {
		return errors.New("usage: may system-auth status")
	}
	appPath, err := systemAuthAppPath()
	if err != nil {
		return err
	}
	if _, err := systemAuthBinaryPath(); err != nil {
		return err
	}
	tmpOut, err := os.CreateTemp("", "onenod-sa-status-*.json")
	if err != nil {
		return err
	}
	outPath := tmpOut.Name()
	_ = tmpOut.Close()
	defer os.Remove(outPath)

	cmd := exec.Command("/usr/bin/open", "-n", "-W", "--stdout", outPath, "-a", appPath, "--args", "status")
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("inspect OneNodSystemAuth.app: %w", err)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		return err
	}
	_, err = deps.stdout.Write(data)
	return err
}

func runSystemAuthSeal(args []string, config cliConfig, deps dependencies) error {
	if runtime.GOOS != "darwin" {
		return errors.New("system-auth seal is only supported on macOS")
	}
	flags := flag.NewFlagSet("system-auth seal", flag.ContinueOnError)
	flags.SetOutput(deps.stderr)
	title := flags.String("title", "", "1Password Agent Vault item title")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("usage: may system-auth seal [--title TITLE]")
	}
	appPath, err := systemAuthAppPath()
	if err != nil {
		return err
	}
	if _, err := systemAuthBinaryPath(); err != nil {
		return err
	}
	credential, err := deps.keychain.Load()
	if err != nil {
		return err
	}
	itemTitle := strings.TrimSpace(*title)
	if itemTitle == "" {
		host, _ := os.Hostname()
		host = strings.TrimSuffix(host, ".local")
		if host == "" {
			host = "Mac"
		}
		itemTitle = "OneNod System Auth — " + host
	}
	mayBin, err := os.Executable()
	if err != nil {
		mayBin = filepath.Join(os.Getenv("HOME"), ".onenod", "bin", "may")
	}
	tmpOut, err := os.CreateTemp("", "onenod-sa-seal-*.json")
	if err != nil {
		return err
	}
	outPath := tmpOut.Name()
	_ = tmpOut.Close()
	defer os.Remove(outPath)

	cmd := exec.Command(
		"/usr/bin/open", "-n", "-W", "--stdout", outPath, "-a", appPath,
		"--args", "seal-gui",
		"--title", itemTitle,
		"--device-id", credential.DeviceID,
		"--may-bin", mayBin,
	)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("seal system password: %w", err)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return errors.New("sealing was cancelled or produced no result")
	}
	_, err = deps.stdout.Write(data)
	return err
}

func resolveSystemAuthVaultItem(
	ctx context.Context,
	client *apiClient,
	explicitItemID string,
	explicitFieldID string,
	deviceID string,
) (catalogItemResult, string, error) {
	fieldID := strings.TrimSpace(explicitFieldID)
	if fieldID == "" {
		fieldID = defaultSystemAuthFieldID
	}
	if strings.TrimSpace(explicitItemID) != "" {
		var resp catalogItemResponse
		if err := client.doJSON(ctx, http.MethodPost, "/v1/catalog/item", catalogItemRequest{
			ItemID: strings.TrimSpace(explicitItemID),
		}, &resp); err != nil {
			return catalogItemResult{}, "", err
		}
		if !catalogHasField(resp.Item, fieldID) {
			return catalogItemResult{}, "", fmt.Errorf("item %s has no field %q", resp.Item.ItemID, fieldID)
		}
		return resp.Item, fieldID, nil
	}
	var search catalogSearchResponse
	if err := client.doJSON(ctx, http.MethodPost, "/v1/catalog/search", catalogSearchRequest{
		Query: defaultSystemAuthQuery,
	}, &search); err != nil {
		return catalogItemResult{}, "", err
	}
	var candidates []catalogItemResult
	for _, item := range search.Items {
		if catalogHasField(item, fieldID) {
			candidates = append(candidates, item)
		}
	}
	if len(candidates) == 0 {
		return catalogItemResult{}, "", errors.New("no OneNod System Auth item found in Agent Vault (run `may system-auth seal` first)")
	}
	if len(candidates) == 1 {
		return candidates[0], fieldID, nil
	}
	// Prefer a title mentioning the current Mac hostname or requester display name
	host, _ := os.Hostname()
	hostLower := strings.ToLower(strings.TrimSuffix(host, ".local"))
	var matched []catalogItemResult
	for _, item := range candidates {
		t := strings.ToLower(item.Title)
		if (hostLower != "" && strings.Contains(t, hostLower)) ||
			(deviceID != "" && strings.Contains(t, strings.ToLower(deviceID))) {
			matched = append(matched, item)
		}
	}
	if len(matched) == 1 {
		return matched[0], fieldID, nil
	}
	return catalogItemResult{}, "", fmt.Errorf("multiple OneNod System Auth items found (%d); specify --item <id>", len(candidates))
}

func catalogHasField(item catalogItemResult, fieldID string) bool {
	for _, f := range item.Fields {
		if f.FieldID == fieldID {
			return true
		}
	}
	return false
}

func runSystemAuthDialog(args []string, config cliConfig, deps dependencies) error {
	if runtime.GOOS != "darwin" {
		return errors.New("system-auth dialog is only supported on macOS")
	}
	flags := flag.NewFlagSet("system-auth dialog", flag.ContinueOnError)
	flags.SetOutput(deps.stderr)
	itemIDFlag := flags.String("item", "", "1Password item ID containing the sealed Mac password")
	fieldIDFlag := flags.String("field", defaultSystemAuthFieldID, "1Password field ID containing the sealed envelope")
	reasonContains := flags.String("reason-contains", "", "Optional substring required in the macOS dialog text")
	waitDialog := flags.Duration("timeout", 30*time.Second, "Maximum time to wait for a macOS dialog to appear")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("usage: may system-auth dialog [--item ID] [--field ID] [--reason-contains TEXT] [--timeout 30s]")
	}
	appPath, err := systemAuthAppPath()
	if err != nil {
		return err
	}
	if _, err := systemAuthBinaryPath(); err != nil {
		return err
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
		return errors.New("system-auth is unavailable in manual local fallback mode")
	}
	client, err := newAPIClient(config.origin, credential, deps.httpClient)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	vaultItem, fieldID, err := resolveSystemAuthVaultItem(ctx, client, *itemIDFlag, *fieldIDFlag, credential.DeviceID)
	if err != nil {
		return err
	}

	sockDir, err := os.MkdirTemp("", "onenod-sa-sock-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(sockDir)
	if err := os.Chmod(sockDir, 0o700); err != nil {
		return err
	}
	sockPath := filepath.Join(sockDir, "helper.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return fmt.Errorf("listen helper socket: %w", err)
	}
	defer ln.Close()
	_ = os.Chmod(sockPath, 0o600)

	openArgs := []string{
		"-n", "-a", appPath,
		"--args", "dialog-session",
		"--socket", sockPath,
		"--timeout", fmt.Sprintf("%.0f", waitDialog.Seconds()),
	}
	if *reasonContains != "" {
		openArgs = append(openArgs, "--reason-contains", *reasonContains)
	}
	if err := exec.Command("/usr/bin/open", openArgs...).Run(); err != nil {
		return fmt.Errorf("launch OneNodSystemAuth.app: %w", err)
	}

	// Accept helper connection
	if ul, ok := ln.(*net.UnixListener); ok {
		_ = ul.SetDeadline(time.Now().Add(10 * time.Second))
	}
	conn, err := ln.Accept()
	if err != nil {
		return fmt.Errorf("OneNodSystemAuth.app did not connect: %w", err)
	}
	defer conn.Close()

	events := make(chan helperDialogEvent, 8)
	go func() {
		defer close(events)
		scanner := bufio.NewScanner(conn)
		scanner.Buffer(make([]byte, 64*1024), 512*1024)
		for scanner.Scan() {
			var ev helperDialogEvent
			if err := json.Unmarshal(scanner.Bytes(), &ev); err == nil {
				events <- ev
			}
		}
	}()

	// Wait for dialog_observed
	var observed helperDialogEvent
	select {
	case ev, ok := <-events:
		if !ok {
			return errors.New("OneNodSystemAuth.app disconnected before observing a dialog")
		}
		if ev.Event == "error" {
			return fmt.Errorf("OneNodSystemAuth.app error: %s", ev.Error)
		}
		if ev.Event != "dialog_observed" {
			return fmt.Errorf("unexpected helper event %q", ev.Event)
		}
		observed = ev
	case <-ctx.Done():
		return errors.New("cancelled while waiting for macOS dialog")
	}

	// Submit system.auth request to Gateway
	caller := callingApplicationContext(config, deps)
	defer caller.Evidence.close()
	idempotencyKey, err := newUUIDv7(time.Now())
	if err != nil {
		return err
	}
	target := systemAuthDialogTarget{
		Initiator:          observed.Initiator,
		InitiatorSigningID: observed.InitiatorSigningID,
		InitiatorTeamID:    observed.InitiatorTeamID,
		InitiatorVerified:  observed.InitiatorVerified,
		Kind:               "macos.dialog",
		Reason:             observed.Reason,
		ScopeSummary:       observed.ScopeSummary,
	}
	reqBody := systemAuthCreateRequest{
		Action:          "system.auth",
		Client:          caller.Observation,
		ExpectedVersion: vaultItem.Version,
		FieldID:         fieldID,
		IdempotencyKey:  idempotencyKey,
		ItemID:          vaultItem.ItemID,
		Target:          target,
	}
	var created requestStatusResponse
	if err := client.doApplicationJSON(ctx, http.MethodPost, "/v1/requests", reqBody, &created, caller); err != nil {
		return fmt.Errorf("create system-auth request: %w", err)
	}
	path := "/v1/requests/" + created.RequestID
	code := strings.ToUpper(created.RequestID[:8])
	fmt.Fprintf(deps.stderr, "System auth %s (%s) is waiting for one Passkey approval.\n", code, observed.Initiator)

	cancelPending := true
	defer func() {
		if !cancelPending {
			return
		}
		cancelCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = client.doCapabilityJSON(cancelCtx, http.MethodPost, path+"/system-auth-result",
			systemAuthResultRequest{Outcome: "cancelled"}, nil, created.PollToken)
		_, _ = conn.Write([]byte(`{"cmd":"cancel"}` + "\n"))
	}()

	waitCtx, endWait, err := approvalWaitContextFrom(ctx, created.ExpiresAt, config.timeout)
	if err != nil {
		return err
	}
	defer endWait()

	// Cancel wait if dialog disappears or session locks while waiting for phone approval
	dialogCtx, cancelDialogWait := context.WithCancel(waitCtx)
	defer cancelDialogWait()
	dialogLostReason := ""
	go func() {
		for {
			select {
			case <-dialogCtx.Done():
				return
			case ev, ok := <-events:
				if !ok {
					dialogLostReason = "helper disconnected"
					cancelDialogWait()
					return
				}
				if ev.Event == "dialog_lost" || ev.Event == "error" {
					dialogLostReason = ev.Reason
					if dialogLostReason == "" {
						dialogLostReason = ev.Error
					}
					cancelDialogWait()
					return
				}
			}
		}
	}()

	var deadline time.Time
	status, err := pollStatus(dialogCtx, config.pollInterval, func() (string, error) {
		var current requestStatusResponse
		if err := client.doPollingJSON(dialogCtx, path+"/status", created.PollToken, &current); err != nil {
			return "", err
		}
		switch current.Status {
		case "approved":
			if current.AuthorizationSource != "pwa-interactive" {
				return "", errors.New("system-auth requires interactive Passkey approval")
			}
			until, parseErr := time.Parse(time.RFC3339Nano, current.AuthorizedUntil)
			if parseErr != nil {
				return "", errors.New("invalid approval deadline")
			}
			deadline = until
		case "pending":
		case "rejected", "expired", "error":
			cancelPending = false
		default:
			return "", fmt.Errorf("unexpected status %q", current.Status)
		}
		return current.Status, nil
	})
	if err != nil {
		if dialogLostReason != "" {
			return fmt.Errorf("macOS dialog closed before approval (%s)", dialogLostReason)
		}
		return err
	}
	if status != "approved" || !deadline.After(time.Now()) {
		return errors.New("system-auth approval is no longer valid")
	}

	// Claim sealed envelope from Gateway (transitions to executing)
	execCtx, endExec := context.WithDeadline(ctx, deadline)
	defer endExec()
	cancelPending = false
	var consumed secretConsumeResponse
	if err := client.doCapabilityJSON(execCtx, http.MethodPost, path+"/consume", consumeRequest{}, &consumed, created.PollToken); err != nil {
		return fmt.Errorf("claim system-auth envelope: %w", err)
	}

	if consumed.Value == nil || strings.TrimSpace(*consumed.Value) == "" {
		_ = client.doCapabilityJSON(execCtx, http.MethodPost, path+"/system-auth-result",
			systemAuthResultRequest{Outcome: "failed", Detail: "empty_envelope"}, nil, created.PollToken)
		return errors.New("gateway returned empty sealed envelope")
	}

	// Deliver ciphertext to OneNodSystemAuth.app for SE unseal + AX fill
	cmdPayload, _ := json.Marshal(map[string]string{
		"cmd":       "unseal_and_fill",
		"device_id": credential.DeviceID,
		"envelope":  *consumed.Value,
	})
	cmdPayload = append(cmdPayload, '\n')
	if _, err := conn.Write(cmdPayload); err != nil {
		_ = client.doCapabilityJSON(execCtx, http.MethodPost, path+"/system-auth-result",
			systemAuthResultRequest{Outcome: "failed", Detail: "helper_write_failed"}, nil, created.PollToken)
		return fmt.Errorf("send envelope to helper: %w", err)
	}

	// Wait for helper fill result
	var filled helperDialogEvent
	select {
	case ev, ok := <-events:
		if !ok {
			_ = client.doCapabilityJSON(execCtx, http.MethodPost, path+"/system-auth-result",
				systemAuthResultRequest{Outcome: "failed", Detail: "helper_closed"}, nil, created.PollToken)
			return errors.New("OneNodSystemAuth.app exited before reporting result")
		}
		filled = ev
	case <-execCtx.Done():
		return errors.New("timed out waiting for helper fill result; check Activity before retrying")
	}

	outcome := "failed"
	detail := filled.Error
	if filled.Event == "filled" && filled.OK {
		outcome = "completed"
		detail = ""
	}
	var finalResp requestStatusResponse
	if err := client.doCapabilityJSON(execCtx, http.MethodPost, path+"/system-auth-result",
		systemAuthResultRequest{Outcome: outcome, Detail: detail}, &finalResp, created.PollToken); err != nil {
		return errors.New("system-auth result unknown on Gateway; check Activity before retrying")
	}
	if outcome != "completed" {
		return fmt.Errorf("macOS dialog fill failed (%s)", detail)
	}
	_, err = fmt.Fprintf(deps.stdout, "System auth %s completed.\n", code)
	return err
}

func runSystemAuthSudo(args []string, config cliConfig, deps dependencies) error {
	if runtime.GOOS != "darwin" {
		return errors.New("system-auth sudo is only supported on macOS")
	}
	flags := flag.NewFlagSet("system-auth sudo", flag.ContinueOnError)
	flags.SetOutput(deps.stderr)
	itemIDFlag := flags.String("item", "", "Optional 1Password item ID containing the sealed Mac password")
	fieldIDFlag := flags.String("field", defaultSystemAuthFieldID, "1Password field ID containing the sealed envelope")
	if err := flags.Parse(args); err != nil {
		return err
	}
	sudoArgs := flags.Args()
	if len(sudoArgs) == 0 {
		return errors.New("usage: may system-auth sudo [--item ID] -- <command...>")
	}
	if _, err := systemAuthBinaryPath(); err != nil {
		return err
	}
	mayBin, err := os.Executable()
	if err != nil {
		return err
	}
	// Create a private temporary SUDO_ASKPASS wrapper invoking this may binary
	tmpDir, err := os.MkdirTemp("", "onenod-sudo-askpass-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)
	_ = os.Chmod(tmpDir, 0o700)
	wrapper := filepath.Join(tmpDir, "askpass.sh")
	var script strings.Builder
	script.WriteString("#!/bin/sh\nexec ")
	script.WriteString(shellSingleQuote(mayBin))
	if config.origin != "" {
		script.WriteString(" --origin ")
		script.WriteString(shellSingleQuote(config.origin))
	}
	script.WriteString(" system-auth sudo-askpass")
	if *itemIDFlag != "" {
		script.WriteString(" --item ")
		script.WriteString(shellSingleQuote(*itemIDFlag))
	}
	if *fieldIDFlag != "" && *fieldIDFlag != defaultSystemAuthFieldID {
		script.WriteString(" --field ")
		script.WriteString(shellSingleQuote(*fieldIDFlag))
	}
	script.WriteString("\n")
	if err := os.WriteFile(wrapper, []byte(script.String()), 0o700); err != nil {
		return err
	}

	cmdArgs := append([]string{"-A"}, sudoArgs...)
	cmd := exec.Command("/usr/bin/sudo", cmdArgs...)
	cmd.Stdin = deps.stdin
	cmd.Stdout = deps.stdout
	cmd.Stderr = deps.stderr
	cmd.Env = append(os.Environ(), "SUDO_ASKPASS="+wrapper)
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return shellPluginProcessExitError{code: exitErr.ExitCode()}
		}
		return err
	}
	return nil
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

func runSystemAuthSudoAskpass(args []string, config cliConfig, deps dependencies) error {
	if runtime.GOOS != "darwin" {
		return errors.New("system-auth sudo-askpass is only supported on macOS")
	}
	flags := flag.NewFlagSet("system-auth sudo-askpass", flag.ContinueOnError)
	flags.SetOutput(deps.stderr)
	itemIDFlag := flags.String("item", os.Getenv("ONENOD_SYSTEM_AUTH_ITEM"), "Optional 1Password item ID")
	fieldIDFlag := flags.String("field", defaultSystemAuthFieldID, "1Password field ID")
	if err := flags.Parse(args); err != nil {
		return err
	}
	helperBin, err := systemAuthBinaryPath()
	if err != nil {
		return err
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
		return errors.New("system-auth is unavailable in manual local fallback mode")
	}
	client, err := newAPIClient(config.origin, credential, deps.httpClient)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	vaultItem, fieldID, err := resolveSystemAuthVaultItem(ctx, client, *itemIDFlag, *fieldIDFlag, credential.DeviceID)
	if err != nil {
		return err
	}

	ppid := os.Getppid()
	sudoCmdLine := inspectParentCommand(ppid)
	targetUser := parseSudoTargetUser(sudoCmdLine)
	cwd, _ := os.Getwd()

	caller := callingApplicationContext(config, deps)
	defer caller.Evidence.close()
	idempotencyKey, err := newUUIDv7(time.Now())
	if err != nil {
		return err
	}
	reqBody := systemAuthCreateRequest{
		Action:          "system.auth",
		Client:          caller.Observation,
		ExpectedVersion: vaultItem.Version,
		FieldID:         fieldID,
		IdempotencyKey:  idempotencyKey,
		ItemID:          vaultItem.ItemID,
		Target: systemAuthSudoTarget{
			Command:    sudoCmdLine,
			Cwd:        cwd,
			Kind:       "macos.sudo",
			TargetUser: targetUser,
		},
	}
	var created requestStatusResponse
	if err := client.doApplicationJSON(ctx, http.MethodPost, "/v1/requests", reqBody, &created, caller); err != nil {
		return fmt.Errorf("create sudo system-auth request: %w", err)
	}
	path := "/v1/requests/" + created.RequestID
	code := strings.ToUpper(created.RequestID[:8])
	fmt.Fprintf(deps.stderr, "OneNod sudo %s (%s) is waiting for one Passkey approval.\n", code, sudoCmdLine)

	cancelPending := true
	defer func() {
		if !cancelPending {
			return
		}
		cancelCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = client.doCapabilityJSON(cancelCtx, http.MethodPost, path+"/system-auth-result",
			systemAuthResultRequest{Outcome: "cancelled"}, nil, created.PollToken)
	}()

	waitCtx, endWait, err := approvalWaitContextFrom(ctx, created.ExpiresAt, config.timeout)
	if err != nil {
		return err
	}
	defer endWait()

	var deadline time.Time
	status, err := pollStatus(waitCtx, config.pollInterval, func() (string, error) {
		if os.Getppid() != ppid {
			return "", errors.New("parent sudo process exited")
		}
		var current requestStatusResponse
		if err := client.doPollingJSON(waitCtx, path+"/status", created.PollToken, &current); err != nil {
			return "", err
		}
		switch current.Status {
		case "approved":
			if current.AuthorizationSource != "pwa-interactive" {
				return "", errors.New("sudo system-auth requires interactive Passkey approval")
			}
			until, parseErr := time.Parse(time.RFC3339Nano, current.AuthorizedUntil)
			if parseErr != nil {
				return "", errors.New("invalid approval deadline")
			}
			deadline = until
		case "pending":
		case "rejected", "expired", "error":
			cancelPending = false
		default:
			return "", fmt.Errorf("unexpected status %q", current.Status)
		}
		return current.Status, nil
	})
	if err != nil {
		return err
	}
	if status != "approved" || !deadline.After(time.Now()) || os.Getppid() != ppid {
		return errors.New("sudo approval is no longer valid")
	}

	execCtx, endExec := context.WithDeadline(ctx, deadline)
	defer endExec()
	cancelPending = false
	var consumed secretConsumeResponse
	if err := client.doCapabilityJSON(execCtx, http.MethodPost, path+"/consume", consumeRequest{}, &consumed, created.PollToken); err != nil {
		return fmt.Errorf("claim sudo envelope: %w", err)
	}

	if consumed.Value == nil || strings.TrimSpace(*consumed.Value) == "" {
		_ = client.doCapabilityJSON(execCtx, http.MethodPost, path+"/system-auth-result",
			systemAuthResultRequest{Outcome: "failed", Detail: "empty_envelope"}, nil, created.PollToken)
		return errors.New("gateway returned empty sealed envelope")
	}

	// Pipe ciphertext into OneNodSystemAuth sudo-unseal; stdout connects directly to sudo's askpass pipe
	// so `may` never receives or buffers the decrypted password.
	unsealCmd := exec.CommandContext(execCtx, helperBin, "sudo-unseal", "--device-id", credential.DeviceID)
	unsealCmd.Stdin = strings.NewReader(*consumed.Value)
	unsealCmd.Stdout = deps.stdout
	unsealCmd.Stderr = deps.stderr
	unsealErr := unsealCmd.Run()

	outcome := "completed"
	detail := ""
	if unsealErr != nil {
		outcome = "failed"
		detail = "sudo_unseal_failed"
	}
	_ = client.doCapabilityJSON(execCtx, http.MethodPost, path+"/system-auth-result",
		systemAuthResultRequest{Outcome: outcome, Detail: detail}, nil, created.PollToken)
	return unsealErr
}

func inspectParentCommand(ppid int) string {
	out, err := exec.Command("/bin/ps", "-p", fmt.Sprintf("%d", ppid), "-o", "command=").Output()
	if err != nil {
		return "sudo"
	}
	cmd := strings.TrimSpace(string(out))
	if cmd == "" {
		return "sudo"
	}
	if len(cmd) > 512 {
		return cmd[:512]
	}
	return cmd
}

func parseSudoTargetUser(cmdLine string) string {
	fields := strings.Fields(cmdLine)
	for i := 0; i < len(fields); i++ {
		if (fields[i] == "-u" || fields[i] == "--user") && i+1 < len(fields) {
			return fields[i+1]
		}
		if strings.HasPrefix(fields[i], "--user=") {
			return strings.TrimPrefix(fields[i], "--user=")
		}
	}
	return "root"
}

func emitJSONLine(w interface{ Write([]byte) (int, error) }, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		return
	}
	_, _ = w.Write(append(data, '\n'))
}

func runSystemAuthBrowserApprove(args []string, config cliConfig, deps dependencies) error {
	if len(args) != 0 {
		return errors.New("usage: may [global flags] system-auth browser-approve")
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
		return errors.New("browser-approve is unavailable in manual local fallback mode")
	}
	client, err := newAPIClient(config.origin, credential, deps.httpClient)
	if err != nil {
		return err
	}

	scanner := bufio.NewScanner(deps.stdin)
	scanner.Buffer(make([]byte, 32*1024), 256*1024)
	if !scanner.Scan() {
		return errors.New("missing browser action target JSON on stdin")
	}
	var target systemAuthBrowserActionTarget
	if err := json.Unmarshal(scanner.Bytes(), &target); err != nil {
		return fmt.Errorf("invalid browser action target JSON: %w", err)
	}
	target.Kind = "browser.action"
	if target.Origin == "" || target.Path == "" || target.PageTitle == "" || target.ActionLabel == "" {
		return errors.New("browser action target requires origin, path, page_title, and action_label")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	caller := callingApplicationContext(config, deps)
	defer caller.Evidence.close()
	idempotencyKey, err := newUUIDv7(time.Now())
	if err != nil {
		return err
	}
	reqBody := systemAuthCreateRequest{
		Action:         "system.auth",
		Client:         caller.Observation,
		IdempotencyKey: idempotencyKey,
		Target:         target,
	}
	var created requestStatusResponse
	if err := client.doApplicationJSON(ctx, http.MethodPost, "/v1/requests", reqBody, &created, caller); err != nil {
		return fmt.Errorf("create browser-approve request: %w", err)
	}
	path := "/v1/requests/" + created.RequestID
	code := strings.ToUpper(created.RequestID[:8])
	emitJSONLine(deps.stdout, map[string]string{
		"code":       code,
		"event":      "pending",
		"request_id": created.RequestID,
	})

	cancelPending := true
	defer func() {
		if !cancelPending {
			return
		}
		cancelCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = client.doCapabilityJSON(cancelCtx, http.MethodPost, path+"/system-auth-result",
			systemAuthResultRequest{Outcome: "cancelled"}, nil, created.PollToken)
	}()

	// Monitor stdin for cancellation while waiting for approval, and capture the receipt line afterward.
	stdinLines := make(chan string, 2)
	go func() {
		defer close(stdinLines)
		for scanner.Scan() {
			stdinLines <- scanner.Text()
		}
	}()

	waitCtx, endWait, err := approvalWaitContextFrom(ctx, created.ExpiresAt, config.timeout)
	if err != nil {
		return err
	}
	defer endWait()

	pollCtx, cancelPoll := context.WithCancel(waitCtx)
	defer cancelPoll()

	var preReceipt *systemAuthResultRequest
	callerDisconnected := false
	approvalDone := make(chan struct{})
	monitorDone := make(chan struct{})
	go func() {
		defer close(monitorDone)
		select {
		case <-approvalDone:
			return
		case line, ok := <-stdinLines:
			if !ok {
				callerDisconnected = true
				cancelPoll()
				return
			}
			var r systemAuthResultRequest
			if err := json.Unmarshal([]byte(line), &r); err == nil && r.Outcome == "cancelled" {
				preReceipt = &r
				cancelPoll()
				return
			}
		}
	}()

	var deadline time.Time
	status, err := pollStatus(pollCtx, config.pollInterval, func() (string, error) {
		var current requestStatusResponse
		if err := client.doPollingJSON(pollCtx, path+"/status", created.PollToken, &current); err != nil {
			return "", err
		}
		switch current.Status {
		case "approved":
			if current.AuthorizationSource != "pwa-interactive" {
				return "", errors.New("browser-approve requires interactive Passkey approval")
			}
			until, parseErr := time.Parse(time.RFC3339Nano, current.AuthorizedUntil)
			if parseErr != nil {
				return "", errors.New("invalid approval deadline")
			}
			deadline = until
		case "pending":
		case "rejected", "expired", "error":
			cancelPending = false
		default:
			return "", fmt.Errorf("unexpected status %q", current.Status)
		}
		return current.Status, nil
	})
	close(approvalDone)
	<-monitorDone
	if err != nil {
		if callerDisconnected || preReceipt != nil {
			return errors.New("browser action cancelled before approval")
		}
		return err
	}
	if status != "approved" || !deadline.After(time.Now()) {
		return errors.New("browser action approval is no longer valid")
	}

	execCtx, endExec := context.WithDeadline(ctx, deadline)
	defer endExec()
	cancelPending = false
	var claimResp map[string]any
	if err := client.doCapabilityJSON(execCtx, http.MethodPost, path+"/consume", consumeRequest{}, &claimResp, created.PollToken); err != nil {
		return fmt.Errorf("claim browser-approve authorization: %w", err)
	}
	emitJSONLine(deps.stdout, map[string]string{
		"authorized_until": deadline.Format(time.RFC3339Nano),
		"event":            "approved",
		"request_id":       created.RequestID,
	})

	// Wait for local execution receipt from stdin
	var receipt systemAuthResultRequest
	select {
	case line, ok := <-stdinLines:
		if !ok {
			receipt = systemAuthResultRequest{Outcome: "failed", Detail: "caller_disconnected"}
		} else if err := json.Unmarshal([]byte(line), &receipt); err != nil ||
			(receipt.Outcome != "completed" && receipt.Outcome != "failed" && receipt.Outcome != "cancelled") {
			receipt = systemAuthResultRequest{Outcome: "failed", Detail: "invalid_receipt"}
		}
	case <-execCtx.Done():
		return errors.New("browser action receipt timed out; check Activity before retrying")
	}

	var finalResp requestStatusResponse
	if err := client.doCapabilityJSON(execCtx, http.MethodPost, path+"/system-auth-result", receipt, &finalResp, created.PollToken); err != nil {
		return errors.New("browser action result unknown on Gateway; check Activity before retrying")
	}
	emitJSONLine(deps.stdout, map[string]string{
		"event":      "finished",
		"outcome":    receipt.Outcome,
		"request_id": created.RequestID,
		"status":     finalResp.Status,
	})
	if receipt.Outcome != "completed" {
		return fmt.Errorf("browser action did not complete (%s)", receipt.Outcome)
	}
	return nil
}

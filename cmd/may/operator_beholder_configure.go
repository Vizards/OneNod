package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

func configureOperatorBeholder(deps dependencies) error {
	if err := requireHumanOperatorTerminal(deps.stdin); err != nil {
		return err
	}
	if err := assertNoCloudflareCredentialEnvironment(); err != nil {
		return err
	}
	unlock, err := acquireOperatorDeploymentLock()
	if err != nil {
		return err
	}
	defer unlock()
	receipt, err := readOperatorDeploymentReceipt()
	if err != nil {
		return err
	}
	if err := ensureNoPendingBeholderTransaction(receipt); err != nil {
		return err
	}
	if receipt.Beholder == nil {
		return errors.New("Beholder is not configured in the deployment receipt; run may operator beholder enable first")
	}
	ctx, cancel := context.WithTimeout(context.Background(), operatorInitializationTimeout)
	defer cancel()
	release, err := releaseSourceFor(deps).Exact(ctx, receipt.ReleaseVersion)
	if err != nil {
		return err
	}
	if release.Manifest.Source.Commit != receipt.SourceCommit ||
		artifactDigestByName(release.Manifest, receipt.DeploymentArtifact) != receipt.DeploymentArtifactSHA {
		return errors.New("deployed release differs from the authenticated operator receipt")
	}
	exact, err := runningReleaseCanConsume(release.Manifest)
	if err != nil || !exact {
		return errors.New("run Beholder configure with the exact installed Release")
	}
	if _, err := validateInstalledLocalUpdateHandoff(receipt.Origin, receipt.ReleaseVersion, receipt.SourceCommit); err != nil {
		return err
	}
	bundle, err := stageVerifiedDeploymentBundle(ctx, release)
	if err != nil {
		return err
	}
	defer os.RemoveAll(bundle.Stage)
	if !bundle.Beholder {
		return errors.New("the verified Release does not include Beholder")
	}
	tools, err := checkBinaryOperatorTools(release.Manifest, false)
	if err != nil {
		return err
	}
	console := &operatorConsole{stdin: deps.stdin, stdout: deps.stdout, stderr: deps.stderr}
	selection, err := existingOperatorProfile(tools.Wrangler, receipt.AccountID, deps, console)
	if err != nil {
		return err
	}
	token, err := readNamedWranglerOAuthToken(tools.Wrangler, selection.Profile)
	if err != nil {
		return err
	}
	subdomain, err := fetchCloudflareAccountSubdomain(deps.cloudflareTransport, receipt.AccountID, token)
	zeroBytes(token)
	if err != nil || subdomain != receipt.AccountSubdomain {
		return errors.New("Cloudflare account does not match the immutable deployment receipt")
	}
	current := receipt.Beholder
	providerURL, err := console.readValue("Confirmed HTTPS model provider endpoint", current.ProviderURL)
	if err != nil || !validBeholderProviderURL(providerURL) {
		return errors.New("model provider endpoint is invalid")
	}
	model, err := console.readValue("Confirmed model alias", current.Model)
	if err != nil || !validBeholderModel(model) {
		return errors.New("model alias is invalid")
	}
	protocol, err := console.readValue(
		"Protocol (auto|openai-decisions|gemini-decisions|jev-decisions|chat-completions)",
		normalizedBeholderProtocol(current.Protocol),
	)
	if err != nil || !validBeholderProtocol(protocol) {
		return errors.New("model protocol is invalid")
	}
	protocol = normalizedBeholderProtocol(protocol)
	threshold, err := console.readValue(
		"Decision threshold (strict|balanced|fast|0.50-0.99)",
		normalizedBeholderDecisionThreshold(current.Threshold),
	)
	if err != nil || !validBeholderDecisionThreshold(threshold) {
		return errors.New("decision threshold is invalid")
	}
	threshold = normalizedBeholderDecisionThreshold(threshold)
	var updateSecret bool
	if providerURL != current.ProviderURL {
		updateSecret, err = console.confirmDefaultYes("Update BEHOLDER_PROVIDER_KEY secret in Wrangler for the new provider endpoint?")
	} else {
		updateSecret, err = console.confirmDefaultNo("Update BEHOLDER_PROVIDER_KEY secret in Wrangler?")
	}
	if err != nil {
		return err
	}
	selected := &operatorBeholderReceipt{
		Worker:      current.Worker,
		ProviderURL: providerURL,
		Model:       model,
		Protocol:    protocol,
		Threshold:   threshold,
	}
	material := &productionInitializationMaterial{
		AccountID: receipt.AccountID, AccountSubdomain: receipt.AccountSubdomain,
		ExecutorName: receipt.ExecutorWorker, ExecutorLocation: receipt.ExecutorLocation, GatewayName: receipt.GatewayWorker,
		OnePasswordAccount: receipt.OnePasswordAccount, AgentVaultID: receipt.OnePasswordVaultID,
		Origin: receipt.Origin, RPID: receipt.RPID, VAPID: vapidCredential{PublicKey: receipt.VAPIDPublicKey}, Beholder: selected,
	}
	if err := renderDeploymentConfigs(bundle, release.Manifest, material); err != nil {
		return err
	}
	workerConfig := bundleBeholderConfig(bundle)
	workerBefore, err := readExactDeploymentVersion(tools.Wrangler, selection.Profile, workerConfig, current.Worker)
	if err != nil || workerBefore != current.VersionID {
		return errors.New("Beholder Worker traffic differs from the deployment receipt")
	}
	fmt.Fprintln(console.stdout, "\nBeholder configuration plan")
	fmt.Fprintf(console.stdout, "  Cloudflare account: %s (%s)\n  Worker: %s (baseline %s)\n", selection.Account.Name, receipt.AccountID, current.Worker, workerBefore)
	fmt.Fprintf(console.stdout, "  Release: %s, source %s\n  Provider: %s\n  Model: %s\n  Protocol: %s\n  Decision threshold: %s\n",
		receipt.ReleaseVersion, receipt.SourceCommit, providerURL, model, protocol, threshold)
	if updateSecret {
		fmt.Fprintln(console.stdout, "  Provider key: will be entered directly into Wrangler's hidden prompt.")
	} else {
		fmt.Fprintln(console.stdout, "  Provider key: keep existing BEHOLDER_PROVIDER_KEY secret unchanged.")
	}
	confirmed, err := console.confirmDefaultNo("Apply this Beholder Worker configuration now?")
	if err != nil || !confirmed {
		return errors.New("Beholder configuration was not confirmed; Cloudflare was unchanged")
	}
	currentWorker, currentErr := readExactDeploymentVersion(tools.Wrangler, selection.Profile, workerConfig, current.Worker)
	if currentErr != nil || currentWorker != workerBefore {
		return errors.New("Beholder Worker traffic changed while reviewing the plan; no mutation was attempted")
	}
	if updateSecret {
		fmt.Fprintln(console.stdout, "Enter the dedicated model provider key in Wrangler's hidden prompt.")
		if err := runWranglerStreaming(tools.Wrangler, selection.Profile, filepath.Dir(workerConfig), []string{
			"secret", "put", "BEHOLDER_PROVIDER_KEY", "--config", workerConfig, "--name", current.Worker,
		}, nil, console, operatorCommandTimeout); err != nil {
			return errors.New("update Beholder provider secret failed")
		}
	}
	workerAfter, err := uploadOrReuseWorkerVersion(tools.Wrangler, selection.Profile, filepath.Dir(workerConfig), workerConfig,
		current.Worker, "", "OneNod "+receipt.ReleaseVersion+" beholder configure", console, []string{"BEHOLDER_PROVIDER_KEY", "BEHOLDER_TRACE_KEY"})
	if err != nil {
		return err
	}
	if err := inspectBeholderWorkerConfiguration(tools.Wrangler, selection.Profile, workerConfig, workerAfter, selected); err != nil {
		return err
	}
	if err := deployWorkerVersion(tools.Wrangler, selection.Profile, filepath.Dir(workerConfig), workerConfig, current.Worker, workerAfter, "OneNod Beholder configure", console); err != nil {
		return err
	}
	if err := waitForBeholderRuntimeVersion(ctx, deps.httpClient, receipt.Origin, receipt.ReleaseVersion, receipt.SourceCommit, updateConvergenceTimeout, updateConvergencePollInterval); err != nil {
		return err
	}
	actualWorker, err := readExactDeploymentVersion(tools.Wrangler, selection.Profile, workerConfig, current.Worker)
	if err != nil || actualWorker != workerAfter {
		return errors.New("Beholder Worker traffic could not be verified after configuration update")
	}
	selected.VersionID = workerAfter
	receipt.Beholder = selected
	receipt.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := writeOperatorDeploymentReceipt(*receipt); err != nil {
		return err
	}
	fmt.Fprintln(console.stdout, "Beholder Worker configuration is updated and verified.")
	return nil
}

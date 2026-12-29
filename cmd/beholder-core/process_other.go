//go:build !darwin

package main

import "errors"

func inspectProcess(pid int) (processIdentity, error) {
	return processIdentity{}, errors.New("process inspection unsupported")
}

func nativeSSHClient([]byte, operationTarget) (processChain, error) {
	return processChain{}, errors.New("OpenSSH peer inspection requires macOS")
}

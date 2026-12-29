//go:build !darwin

package main

func verifiedNativeRuntime(string, processIdentity, string) bool { return false }

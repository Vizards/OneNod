//go:build !darwin || !cgo

package maccheck

import "errors"

type hardwareKey struct{}

func newHardwareKey([]byte) (hardwareKey, error) {
	return hardwareKey{}, errors.New("Mac checks require a macOS build with Secure Enclave support")
}
func (hardwareKey) exchange([]byte, []byte) bool { return false }
func (hardwareKey) active() bool                 { return false }
func (hardwareKey) close()                       {}

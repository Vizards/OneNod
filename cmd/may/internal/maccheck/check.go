// Package maccheck answers a single OneNod diagnostic challenge.
// Only an opaque receipt leaves this package. No login credential is involved.
package maccheck

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sync"
)

const protocol = "onenod.system.auth.check.v1"

var errChallenge = errors.New("could not verify this Mac check challenge")
var encoding = base64.RawURLEncoding.Strict()

type Challenge struct {
	RequestID  string `json:"request_id"`
	SenderKey  string `json:"sender_key"`
	IV         string `json:"iv"`
	Ciphertext string `json:"ciphertext"`
}

type Check struct {
	key    hardwareKey
	public string
	mu     sync.Mutex
	closed bool
}

func New() (*Check, error) {
	var public [65]byte
	key, err := newHardwareKey(public[:])
	if err != nil {
		return nil, err
	}
	return &Check{key: key, public: encoding.EncodeToString(public[:])}, nil
}

func (c *Check) PublicKey() string { return c.public }
func (c *Check) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closeLocked()
}

func (c *Check) closeLocked() {
	if !c.closed {
		c.closed = true
		c.key.close()
	}
}

// A switch away from the original session invalidates this check permanently.
func (c *Check) Active() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return false
	}
	if c.key.active() {
		return true
	}
	c.closeLocked()
	return false
}

// Answer consumes this key on the first attempt, even after invalid input.
// Derive the binding locally. Never accept a binding supplied by the server.
func (c *Check) Answer(requestID, deviceID string, canonicalBody []byte, challenge Challenge) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.closeLocked()
	if c.closed || !c.key.active() || requestID == "" || requestID != challenge.RequestID ||
		deviceID == "" || len(canonicalBody) == 0 {
		return "", errChallenge
	}
	digest := sha256.Sum256(canonicalBody)
	binding, err := json.Marshal([]string{protocol, requestID, deviceID, encoding.EncodeToString(digest[:]), challenge.SenderKey})
	if err != nil {
		return "", errChallenge
	}
	proof := c.answer(binding, challenge)
	if proof == "" || !c.key.active() {
		return "", errChallenge
	}
	return proof, nil
}

func (c *Check) answer(binding []byte, challenge Challenge) string {
	peer := decode(challenge.SenderKey, 65)
	iv := decode(challenge.IV, 12)
	ciphertext := decode(challenge.Ciphertext, 32+16)
	if _, err := ecdh.P256().NewPublicKey(peer); err != nil || iv == nil || ciphertext == nil {
		return ""
	}
	var shared [32]byte
	defer clear(shared[:])
	if !c.key.exchange(peer, shared[:]) {
		return ""
	}
	raw, err := hkdf.Key(sha256.New, shared[:], binding, protocol+".key", 32)
	if err != nil {
		return ""
	}
	defer clear(raw)
	block, err := aes.NewCipher(raw)
	if err != nil {
		return ""
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return ""
	}
	nonce, err := aead.Open(nil, iv, ciphertext, binding)
	if err != nil {
		return ""
	}
	defer clear(nonce)
	mac := hmac.New(sha256.New, nonce)
	mac.Write(binding)
	return encoding.EncodeToString(mac.Sum(nil))
}

func decode(s string, n int) []byte {
	if len(s) != encoding.EncodedLen(n) {
		return nil
	}
	b, err := encoding.DecodeString(s)
	if err != nil || len(b) != n {
		return nil
	}
	return b
}

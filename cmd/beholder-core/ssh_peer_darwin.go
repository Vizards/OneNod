//go:build darwin

package main

/*
#cgo LDFLAGS: -lbsm -framework Security -framework CoreFoundation
#include <bsm/libbsm.h>
#include <Security/Security.h>
#include <string.h>

static int openssh_peer(const unsigned char *bytes, size_t size, int git) {
    audit_token_t token;
    if (size != sizeof(token)) return -1;
    memcpy(&token, bytes, size);
    CFDataRef data = CFDataCreate(NULL, bytes, size);
    if (!data) return -1;
    const void *key = kSecGuestAttributeAudit, *value = data;
    CFDictionaryRef attrs = CFDictionaryCreate(NULL, &key, &value, 1,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    SecRequirementRef req = NULL;
    SecCodeRef code = NULL;
    CFStringRef requirement = git ? CFSTR("anchor apple and identifier \"com.apple.ssh-keygen\"")
                                  : CFSTR("anchor apple and identifier \"com.apple.ssh\"");
    int ok = attrs && SecCodeCopyGuestWithAttributes(NULL, attrs, kSecCSDefaultFlags, &code) == errSecSuccess &&
        SecRequirementCreateWithString(requirement, kSecCSDefaultFlags, &req) == errSecSuccess &&
        SecCodeCheckValidity(code, kSecCSDefaultFlags, req) == errSecSuccess;
    if (req) CFRelease(req);
    if (code) CFRelease(code);
    if (attrs) CFRelease(attrs);
    CFRelease(data);
    return ok ? audit_token_to_pid(token) : -1;
}
*/
import "C"
import (
	"errors"
	"unsafe"
)

func nativeSSHClient(token []byte, target operationTarget) (processChain, error) {
	bad := errors.New("unverified OpenSSH peer")
	if len(token) != C.sizeof_audit_token_t {
		return processChain{}, bad
	}
	var git C.int
	path := "/usr/bin/ssh"
	switch target.Operation {
	case "git.ssh-signature":
		git, path = 1, "/usr/bin/ssh-keygen"
	case "ssh.authentication":
		if target.HostKeyFingerprint == "" || target.RemoteUser == "" {
			return processChain{}, bad
		}
	default:
		return processChain{}, bad
	}
	// Capture the ancestry first, then validate that the socket still belongs to
	// this incarnation of the process (the audit token includes the PID version).
	var t C.audit_token_t
	C.memcpy(unsafe.Pointer(&t), unsafe.Pointer(&token[0]), C.sizeof_audit_token_t)
	pid := int(C.audit_token_to_pid(t))
	chain, err := captureProcessChain(pid)
	if err != nil || len(chain.Nodes) == 0 || chain.Nodes[0].Path != path {
		return processChain{}, bad
	}
	if int(C.openssh_peer((*C.uchar)(&token[0]), C.size_t(len(token)), git)) != pid || !kernelProcessAlive(chain.Nodes[0]) {
		return processChain{}, bad
	}
	return chain, nil
}

//go:build darwin

package main

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <Security/Security.h>
#include <stdlib.h>
static int native_matches(int pid, const char *hash, int claude) {
    CFNumberRef number = CFNumberCreate(NULL, kCFNumberIntType, &pid);
    if (number == NULL) return 0;
    const void *key = kSecGuestAttributePid, *value = number;
    CFDictionaryRef attributes = CFDictionaryCreate(NULL, &key, &value, 1,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFStringRef text = NULL;
    if (hash != NULL && hash[0] != '\0') {
        text = CFStringCreateWithFormat(NULL, NULL,
            claude ? CFSTR("anchor apple generic and identifier \"com.anthropic.claude-code\" and certificate leaf[subject.OU] = Q6L2SF6YDW and cdhash H\"%s\"")
                   : CFSTR("anchor apple generic and identifier cli and certificate leaf[subject.OU] = EQHXZ8M8AV and cdhash H\"%s\""),
            hash);
    } else {
        text = claude
            ? CFRetain(CFSTR("anchor apple generic and identifier \"com.anthropic.claude-code\" and certificate leaf[subject.OU] = Q6L2SF6YDW"))
            : CFRetain(CFSTR("anchor apple generic and identifier cli and certificate leaf[subject.OU] = EQHXZ8M8AV"));
    }
    SecRequirementRef requirement = NULL;
    SecCodeRef code = NULL;
    int ok = attributes && text &&
        SecRequirementCreateWithString(text, kSecCSDefaultFlags, &requirement) == errSecSuccess &&
        SecCodeCopyGuestWithAttributes(NULL, attributes, kSecCSDefaultFlags, &code) == errSecSuccess &&
        SecCodeCheckValidity(code, kSecCSDefaultFlags, requirement) == errSecSuccess;
    if (code) CFRelease(code);
    if (requirement) CFRelease(requirement);
    if (text) CFRelease(text);
    if (attributes) CFRelease(attributes);
    CFRelease(number);
    return ok;
}
*/
import "C"
import "unsafe"

func verifiedNativeRuntime(harness string, runtime processIdentity, hash string) bool {
	c := C.CString(hash)
	defer C.free(unsafe.Pointer(c))
	var claude C.int
	switch harness {
	case "claude":
		claude = 1
	case "agy":
	default:
		return false
	}
	return C.native_matches(C.int(runtime.PID), c, claude) != 0 && kernelProcessAlive(runtime)
}

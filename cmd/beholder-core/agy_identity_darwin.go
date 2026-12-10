//go:build darwin

package main

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <Security/Security.h>
#include <stdlib.h>
static int agy_matches(int pid, const char *hash) {
    CFNumberRef number = CFNumberCreate(NULL, kCFNumberIntType, &pid);
    if (number == NULL) return 0;
    const void *key = kSecGuestAttributePid, *value = number;
    CFDictionaryRef attributes = CFDictionaryCreate(NULL, &key, &value, 1,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFStringRef text = CFStringCreateWithFormat(NULL, NULL,
        CFSTR("anchor apple generic and identifier cli and certificate leaf[subject.OU] = EQHXZ8M8AV and cdhash H\"%s\""), hash);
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

func verifiedAgyRuntime(runtime processIdentity, hash string) bool {
	c := C.CString(hash)
	defer C.free(unsafe.Pointer(c))
	return C.agy_matches(C.int(runtime.PID), c) != 0 && kernelProcessAlive(runtime)
}

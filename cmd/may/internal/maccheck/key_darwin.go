//go:build darwin && cgo

package maccheck

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation -framework CoreGraphics
#include <CoreGraphics/CGSession.h>
#include <notify.h>
#include <unistd.h>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <string.h>

// An active console session is required. These public session keys alone
// do not establish screen lock state or user presence.
static int checkConsoleOwner(void) {
    CFDictionaryRef session = CGSessionCopyCurrentDictionary();
    if (!session) return 0;
    CFNumberRef uid = CFDictionaryGetValue(session, kCGSessionUserIDKey);
    int64_t number = -1;
    int active = uid && CFGetTypeID(uid) == CFNumberGetTypeID()
        && CFNumberGetValue(uid, kCFNumberSInt64Type, &number)
        && number == getuid() && number == geteuid()
        && CFDictionaryGetValue(session, kCGSessionLoginDoneKey) == kCFBooleanTrue
        && CFDictionaryGetValue(session, kCGSessionOnConsoleKey) == kCFBooleanTrue;
    CFRelease(session);
    return active;
}

static int startConsoleWatch(int *token) {
    int changed = 0;
    if (notify_register_check(kCGNotifyGUIConsoleSessionChanged, token) != NOTIFY_STATUS_OK) return 0;
    // The initial check establishes the baseline for subsequent polling.
    if (notify_check(*token, &changed) == NOTIFY_STATUS_OK && checkConsoleOwner()) return 1;
    notify_cancel(*token);
    return 0;
}

static int sameConsoleSession(int token) {
    int changed = 0;
    return notify_check(token, &changed) == NOTIFY_STATUS_OK && !changed && checkConsoleOwner();
}

// There is no persistent keychain item or software-key fallback.
static SecKeyRef newCheckKey(unsigned char *out, int *needsUnlock) {
    SecAccessControlRef access = SecAccessControlCreateWithFlags(NULL,
        kSecAttrAccessibleWhenUnlockedThisDeviceOnly, kSecAccessControlPrivateKeyUsage, NULL);
    if (!access) return NULL;
    int bits = 256;
    CFNumberRef size = CFNumberCreate(NULL, kCFNumberIntType, &bits);
    const void *privateKeys[] = { kSecAttrIsPermanent, kSecAttrAccessControl };
    const void *privateValues[] = { kCFBooleanFalse, access };
    CFDictionaryRef options = CFDictionaryCreate(NULL, privateKeys, privateValues, 2,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    const void *keys[] = { kSecAttrKeyType, kSecAttrKeySizeInBits, kSecAttrTokenID, kSecPrivateKeyAttrs };
    const void *values[] = { kSecAttrKeyTypeECSECPrimeRandom, size, kSecAttrTokenIDSecureEnclave, options };
    CFDictionaryRef attributes = CFDictionaryCreate(NULL, keys, values, 4,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFErrorRef error = NULL;
    SecKeyRef key = SecKeyCreateRandomKey(attributes, &error);
    if (error) {
        *needsUnlock = CFEqual(CFErrorGetDomain(error), kCFErrorDomainOSStatus)
            && CFErrorGetCode(error) == errSecInteractionNotAllowed;
        CFRelease(error);
    }
    CFRelease(attributes);
    CFRelease(options);
    CFRelease(size);
    CFRelease(access);
    if (key == NULL) return NULL;
    SecKeyRef publicKey = SecKeyCopyPublicKey(key);
    CFDataRef data = publicKey ? SecKeyCopyExternalRepresentation(publicKey, NULL) : NULL;
    if (publicKey) CFRelease(publicKey);
    if (data == NULL || CFDataGetLength(data) != 65) {
        if (data) CFRelease(data);
        CFRelease(key);
        return NULL;
    }
    memcpy(out, CFDataGetBytePtr(data), 65);
    CFRelease(data);
    return key;
}

static void releaseCheckKey(SecKeyRef key) { CFRelease(key); }

static int exchangeCheckKey(SecKeyRef key, const unsigned char *peer, unsigned char *out) {
    const void *keys[] = { kSecAttrKeyType, kSecAttrKeyClass };
    const void *values[] = { kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeyClassPublic };
    CFDictionaryRef attributes = CFDictionaryCreate(NULL, keys, values, 2,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDataRef encoded = CFDataCreate(NULL, peer, 65);
    SecKeyRef publicKey = SecKeyCreateWithData(encoded, attributes, NULL);
    CFRelease(encoded);
    CFRelease(attributes);
    if (publicKey == NULL) return 0;
    CFDictionaryRef params = CFDictionaryCreate(NULL, NULL, NULL, 0,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDataRef shared = SecKeyCopyKeyExchangeResult(key, kSecKeyAlgorithmECDHKeyExchangeStandard, publicKey, params, NULL);
    CFRelease(params);
    CFRelease(publicKey);
    if (shared == NULL) return 0;
    int valid = CFDataGetLength(shared) == 32;
    if (valid) memcpy(out, CFDataGetBytePtr(shared), 32);
    CFRelease(shared);
    return valid;
}
*/
import "C"
import "errors"

type hardwareKey struct {
	ref   C.SecKeyRef
	watch C.int
}

func newHardwareKey(public []byte) (hardwareKey, error) {
	var token C.int
	if C.startConsoleWatch(&token) == 0 {
		return hardwareKey{}, errors.New("Mac checks require an active console session")
	}
	var needsUnlock C.int
	ref := C.newCheckKey((*C.uchar)(&public[0]), &needsUnlock)
	if ref == 0 {
		C.notify_cancel(token)
		if needsUnlock != 0 {
			return hardwareKey{}, errors.New("macOS denied key access. Mac checks require an unlocked session. No request was sent")
		}
		return hardwareKey{}, errors.New("a temporary Secure Enclave key is unavailable")
	}
	return hardwareKey{ref, token}, nil
}

func (k hardwareKey) exchange(peer, out []byte) bool {
	return C.exchangeCheckKey(k.ref, (*C.uchar)(&peer[0]), (*C.uchar)(&out[0])) == 1
}

func (k hardwareKey) active() bool { return k.ref != 0 && C.sameConsoleSession(k.watch) == 1 }

func (k hardwareKey) close() {
	if k.ref != 0 {
		C.notify_cancel(k.watch)
		C.releaseCheckKey(k.ref)
	}
}

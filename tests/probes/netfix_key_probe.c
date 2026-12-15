// SPDX-License-Identifier: GPL-3.0-or-later
// C counterpart of netfix_key_probe.m for Linux LLVM. Public LP64 interface
// declarations only. Apple Security (apple-oss-distributions/Security, db15acbe,
// base/SecBase.h, keychain/headers/{SecAccessControl,SecKey,SecItem}.h) and
// swiftlang/swift-corelibs-foundation, Sources/CoreFoundation/include/CF*.h.
// The only implementations of these APIs are in the running guest frameworks.

#include "netfix_locks.h"
#include "netfix_hsa_check.h"

typedef const void *Ref;
typedef unsigned char Boolean;
typedef long Index;
extern int puts(const char *), printf(const char *, ...), fflush(void *);
extern int access(const char *, int);
extern unsigned sleep(unsigned);
extern Ref const kCFBooleanFalse, kCFErrorDomainOSStatus;
struct CallbackTable;
extern const struct CallbackTable kCFTypeDictionaryKeyCallBacks, kCFTypeDictionaryValueCallBacks;
extern Ref CFDictionaryCreate(Ref, const Ref *, const Ref *, Index, Ref, Ref);
extern Ref CFDictionaryGetValue(Ref, Ref);
extern Ref CFNumberCreate(Ref, Index, const void *);
extern Ref CFDataCreate(Ref, const unsigned char *, Index);
extern Ref CFErrorGetDomain(Ref);
extern Index CFErrorGetCode(Ref);
// Public Core Foundation CFError and CFBase declarations. The probe only
// inspects errors returned by its own disposable, nonpersistent key requests.
extern unsigned long CFGetTypeID(Ref), CFErrorGetTypeID(void);
extern Ref CFErrorCopyUserInfo(Ref);
extern Ref const kCFErrorUnderlyingErrorKey, kCFErrorDomainPOSIX, kCFErrorDomainMach, kCFErrorDomainCocoa;
extern Boolean CFEqual(Ref, Ref);
extern void CFRelease(Ref);

extern Ref const kSecAttrIsPermanent, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom;
extern Ref const kSecAttrKeySizeInBits, kSecPrivateKeyAttrs, kSecPublicKeyAttrs;
extern Ref const kSecAttrAccessibleWhenUnlockedThisDeviceOnly, kSecAttrAccessControl;
extern Ref const kSecAttrTokenID, kSecAttrTokenIDSecureEnclave;
extern Ref const kSecKeyAlgorithmECDSASignatureMessageX962SHA256;
extern Ref SecAccessControlCreateWithFlags(Ref, Ref, unsigned long, Ref *);
extern Ref SecKeyCreateRandomKey(Ref, Ref *);
extern Ref SecKeyCopyAttributes(Ref);
extern Ref SecKeyCopyPublicKey(Ref);
extern Ref SecKeyCreateSignature(Ref, Ref, Ref, Ref *);
extern Boolean SecKeyVerifySignature(Ref, Ref, Ref, Ref, Ref *);

enum { kCFNumberSInt32Type = 3, kSecAccessControlPrivateKeyUsage = 1u << 30,
       errSecVerifyFailed = -67808 };

static Ref dict(const Ref *keys, const Ref *values, Index count) {
    return CFDictionaryCreate(0, keys, values, count, &kCFTypeDictionaryKeyCallBacks,
                              &kCFTypeDictionaryValueCallBacks);
}

// Never print the error description, user-info dictionary or any key data.
static void report_cause(const char *mode, Ref error) {
    Ref info = error ? CFErrorCopyUserInfo(error) : 0;
    Ref nested = info ? CFDictionaryGetValue(info, kCFErrorUnderlyingErrorKey) : 0;
    const char *type = "none";
    long code = 0;
    if (nested && CFGetTypeID(nested) == CFErrorGetTypeID()) {
        Ref domain = CFErrorGetDomain(nested);
        type = CFEqual(domain, kCFErrorDomainOSStatus) ? "osstatus" :
               CFEqual(domain, kCFErrorDomainPOSIX) ? "posix" :
               CFEqual(domain, kCFErrorDomainMach) ? "mach" :
               CFEqual(domain, kCFErrorDomainCocoa) ? "cocoa" : "other";
        code = CFErrorGetCode(nested);
    }
    if (info) CFRelease(info);
    printf("NETFIX_CAUSE mode=%s domain=%s code=%ld\n", mode, type, code);
}

static int exercise(const char *mode, int enclave, int withACL) {
    const char *stage = "access", *token = "unknown", *domain = "none";
    Ref error = 0, acl = 0, bits = 0, priv = 0, pub = 0, params = 0, key = 0;
    Ref attrs = 0, verifyKey = 0, message = 0, changed = 0, signature = 0;
    const Ref algorithm = kSecKeyAlgorithmECDSASignatureMessageX962SHA256;
    int success = 0, size = 256;
    long code = 0;
    printf("NETFIX_KEY BEGIN mode=%s\n", mode);
    fflush(0);

    if (withACL) {
        acl = SecAccessControlCreateWithFlags(0, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                              kSecAccessControlPrivateKeyUsage, &error);
        if (!acl) goto done;
    }
    const Ref attrKeys[] = {kSecAttrIsPermanent, kSecAttrAccessControl};
    const Ref attrValues[] = {kCFBooleanFalse, acl};
    priv = dict(attrKeys, attrValues, withACL ? 2 : 1);
    pub = dict(attrKeys, attrValues, 1);
    bits = CFNumberCreate(0, kCFNumberSInt32Type, &size);
    if (!priv || !pub || !bits) goto done;
    const Ref keys[] = {kSecAttrKeyType, kSecAttrKeySizeInBits, kSecPrivateKeyAttrs,
                        kSecPublicKeyAttrs, kSecAttrTokenID};
    const Ref values[] = {kSecAttrKeyTypeECSECPrimeRandom, bits, priv, pub, kSecAttrTokenIDSecureEnclave};
    params = dict(keys, values, enclave ? 5 : 4);
    if (!params) goto done;
    stage = "create";
    key = SecKeyCreateRandomKey(params, &error);
    if (!key) goto done;
    stage = "attributes";
    attrs = SecKeyCopyAttributes(key);
    if (!attrs) goto done;
    Ref attr = CFDictionaryGetValue(attrs, kSecAttrTokenID);
    int matched = attr && CFEqual(attr, kSecAttrTokenIDSecureEnclave);
    token = matched ? "yes" : (!attr && enclave ? "unknown" : "no");
    if (enclave ? !matched : attr != 0) goto done;
    stage = "public";
    verifyKey = SecKeyCopyPublicKey(key);
    if (!verifyKey) goto done;
    stage = "sign";
    static const unsigned char original[] = "netfix-key-0", different[] = "netfix-key-1";
    message = CFDataCreate(0, original, sizeof(original)-1);
    changed = CFDataCreate(0, different, sizeof(different)-1);
    if (!message || !changed) goto done;
    signature = SecKeyCreateSignature(key, algorithm, message, &error);
    if (!signature) goto done;
    stage = "verify";
    if (!SecKeyVerifySignature(verifyKey, algorithm, message, signature, &error)) goto done;
    stage = "negative";
    if (SecKeyVerifySignature(verifyKey, algorithm, changed, signature, &error)) goto done;
    if (!error || !CFEqual(CFErrorGetDomain(error), kCFErrorDomainOSStatus) ||
        CFErrorGetCode(error) != errSecVerifyFailed) goto done;
    CFRelease(error);
    error = 0;
    success = 1;
    stage = "ok";
done:
    if (error) {
        domain = CFEqual(CFErrorGetDomain(error), kCFErrorDomainOSStatus) ? "osstatus" : "other";
        code = CFErrorGetCode(error);
    }
    report_cause(mode, error);
    printf("NETFIX_KEY RESULT mode=%s stage=%s domain=%s code=%ld token=%s\n",
           mode, stage, domain, code, token);
    fflush(0);
    const Ref release[] = {error, signature, message, changed, verifyKey, attrs, key, params, priv, pub, bits, acl};
    for (unsigned i = 0; i < sizeof(release)/sizeof(release[0]); ++i)
        if (release[i]) CFRelease(release[i]);
    return success;
}

int main(void) {
    puts("NETFIX_KEY READY");
    fflush(0);
    // The host releases each case independently after sampling the preceding interval.
    const char *modes[] = {"software_default", "software_acl", "enclave_default", "enclave_acl", "software_after"};
    const char *signals[] = {
        "/private/var/idroid/netfix-key-probe.go.software_default",
        "/private/var/idroid/netfix-key-probe.go.software_acl",
        "/private/var/idroid/netfix-key-probe.go.enclave_default",
        "/private/var/idroid/netfix-key-probe.go.enclave_acl",
        "/private/var/idroid/netfix-key-probe.go.software_after"
    };
    int passed = 1;
    for (unsigned i = 0; i < sizeof(modes) / sizeof(*modes); ++i) {
        for (int second = 0; access(signals[i], 0) != 0; ++second) {
            if (second >= (i == 0 ? 390 : 90)) return 2;
            sleep(1);
        }
        if (!exercise(modes[i], i == 2 || i == 3, i == 1 || i == 3)) passed = 0;
    }
    puts("NETFIX_KEY DONE");
    fflush(0);
    int locks = netfix_test_locks();
    int hsa = netfix_test_hsa();
    puts("NETFIX_AUX DONE");
    fflush(0);
    return passed && locks && hsa ? 0 : 1;
}

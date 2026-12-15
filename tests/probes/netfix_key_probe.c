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
extern Ref CFStringCreateWithCString(Ref, const char *, unsigned);
extern void *dlopen(const char *, int);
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

// Compare only published error domains. Never print arbitrary domain names,
// error text, keys, or the userInfo dictionary. Darwin dlfcn.h defines
// RTLD_DEFAULT and RTLD_LAZY. Domain constants from the public iOS
// CryptoTokenKit and LocalAuthentication frameworks, when loaded.
static int domain_matches(Ref domain, const char *symbol, const char *fallback) {
    Ref const *name = (Ref const *)dlsym((void *)-2L, symbol);
    if (name && *name && CFEqual(domain, *name)) return 1;
    Ref alt = CFStringCreateWithCString(0, fallback, 0x08000100u); // kCFStringEncodingUTF8
    int ok = alt && CFEqual(domain, alt);
    if (alt) CFRelease(alt);
    return ok;
}

static const char *error_family(Ref error) {
    if (!error) return "none";
    Ref d = CFErrorGetDomain(error);
    if (!d) return "other";
    if (CFEqual(d, kCFErrorDomainOSStatus)) return "osstatus";
    if (CFEqual(d, kCFErrorDomainPOSIX)) return "posix";
    if (CFEqual(d, kCFErrorDomainMach)) return "mach";
    if (CFEqual(d, kCFErrorDomainCocoa)) return "cocoa";
    if (domain_matches(d, "TKErrorDomain", "CryptoTokenKit")) return "ctk";
    if (domain_matches(d, "LAErrorDomain", "com.apple.LocalAuthentication")) return "la";
    if (domain_matches(d, "NSURLErrorDomain", "NSURLErrorDomain")) return "url";
    return "other";
}

static void report_detail(const char *mode, Ref error, unsigned level) {
    Ref info = error ? CFErrorCopyUserInfo(error) : 0;
    Ref nested = info ? CFDictionaryGetValue(info, kCFErrorUnderlyingErrorKey) : 0;
    if (nested && (nested == error || CFGetTypeID(nested) != CFErrorGetTypeID())) nested = 0;
    if (level == 1)
        printf("NETFIX_CAUSE mode=%s domain=%s code=%ld\n", mode, error_family(nested),
               nested ? CFErrorGetCode(nested) : 0L);
    else if (nested)
        printf("NETFIX_DETAIL mode=%s level=%u domain=%s code=%ld\n", mode, level,
               error_family(nested), CFErrorGetCode(nested));
    if (nested && level < 3) report_detail(mode, nested, level + 1);
    if (info) CFRelease(info);
}

// Public LAContext.canEvaluatePolicy:error: is a readiness query. Do not
// invoke evaluatePolicy, create a credential, or ask for a user interaction.
// Public LP64 signatures from the iOS Objective-C runtime and LAContext.h.
static void check_readiness(const char *timing) {
    typedef void *(*lookup_fn)(const char *);
    typedef void *(*get_fn)(void *, void *);
    typedef void (*drop_fn)(void *, void *);
    typedef _Bool (*check_fn)(void *, void *, long, Ref *);
    void *scope = (void *)-2L;
    const char *stage = "framework";
    int possible = 0;
    Ref error = 0;
    if (!dlopen("/System/Library/Frameworks/LocalAuthentication.framework/LocalAuthentication", 1)) goto done;
    lookup_fn cls = (lookup_fn)dlsym(scope, "objc_getClass");
    lookup_fn sel = (lookup_fn)dlsym(scope, "sel_registerName");
    void *msg = dlsym(scope, "objc_msgSend");
    stage = "runtime";
    if (!cls || !sel || !msg) goto done;
    void *type = cls("LAContext");
    if (!type) goto done;
    stage = "context";
    void *context = ((get_fn)msg)(type, sel("new"));
    if (!context) goto done;
    stage = "policy";
    possible = ((check_fn)msg)(context, sel("canEvaluatePolicy:error:"), 2L, &error);
    printf("NETFIX_POLICY timing=%s stage=%s available=%d domain=%s code=%ld\n", timing,
           stage, possible, error_family(error), error ? CFErrorGetCode(error) : 0L);
    fflush(0);
    ((drop_fn)msg)(context, sel("release"));
    return;
done:
    printf("NETFIX_POLICY timing=%s stage=%s available=0 domain=none code=0\n", timing, stage);
    fflush(0);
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
    report_detail(mode, error, 1);
    printf("NETFIX_KEY RESULT mode=%s stage=%s domain=%s code=%ld token=%s\n",
           mode, stage, domain, code, token);
    fflush(0);
    const Ref release[] = {error, signature, message, changed, verifyKey, attrs, key, params, priv, pub, bits, acl};
    for (unsigned i = 0; i < sizeof(release)/sizeof(release[0]); ++i)
        if (release[i]) CFRelease(release[i]);
    return success;
}

int main(int argc, char **argv) {
    const int early = argc > 1 && argv[1][0] == 'e';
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
        if (early && i == 2) check_readiness("early");
        if (!exercise(modes[i], i == 2 || i == 3, i == 1 || i == 3)) passed = 0;
    }
    puts("NETFIX_KEY DONE");
    fflush(0);
    int locks = netfix_test_locks();
    int hsa = netfix_test_hsa();
    if (!early) check_readiness("late");
    puts("NETFIX_AUX DONE");
    fflush(0);
    return passed && locks && hsa ? 0 : 1;
}

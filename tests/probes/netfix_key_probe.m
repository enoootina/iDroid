// SPDX-License-Identifier: GPL-3.0-or-later
// Local diagnostic using the public iPhoneOS SDK Security and Foundation APIs.
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#include <stdio.h>
#include <unistd.h>

typedef struct {
    const char *stage, *domain, *token;
    long code;
} Result;

static BOOL exercise(BOOL enclave, BOOL withACL, Result *r) {
    CFErrorRef error = NULL;
    SecKeyRef key = NULL, pub = NULL;
    CFDataRef signature = NULL;
    @try {
        NSMutableDictionary *priv = [@{(__bridge id)kSecAttrIsPermanent: @NO} mutableCopy];
        NSMutableDictionary *params = [@{
            (__bridge id)kSecAttrKeyType: (__bridge id)kSecAttrKeyTypeECSECPrimeRandom,
            (__bridge id)kSecAttrKeySizeInBits: @256,
            (__bridge id)kSecPrivateKeyAttrs: priv,
            (__bridge id)kSecPublicKeyAttrs: @{(__bridge id)kSecAttrIsPermanent: @NO}
        } mutableCopy];
        if (withACL) {
            r->stage = "access";
            id acl = CFBridgingRelease(SecAccessControlCreateWithFlags(
                NULL, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                kSecAccessControlPrivateKeyUsage, &error));
            if (!acl) return NO;
            priv[(__bridge id)kSecAttrAccessControl] = acl;
        }
        if (enclave) {
            params[(__bridge id)kSecAttrTokenID] = (__bridge id)kSecAttrTokenIDSecureEnclave;
        }

        r->stage = "create";
        key = SecKeyCreateRandomKey((__bridge CFDictionaryRef)params, &error);
        if (!key) return NO;

        r->stage = "attributes";
        NSDictionary *attrs = CFBridgingRelease(SecKeyCopyAttributes(key));
        if (!attrs) return NO;
        id token = attrs[(__bridge id)kSecAttrTokenID];
        BOOL matches = [token isEqual:(__bridge id)kSecAttrTokenIDSecureEnclave];
        r->token = matches ? "yes" : (!token && enclave ? "unknown" : "no");
        if (enclave ? !matches : token != nil) return NO;

        r->stage = "public";
        pub = SecKeyCopyPublicKey(key);
        if (!pub) return NO;
        SecKeyAlgorithm alg = kSecKeyAlgorithmECDSASignatureMessageX962SHA256;
        NSData *message = [@"netfix-key-0" dataUsingEncoding:NSUTF8StringEncoding];
        NSData *changed = [@"netfix-key-1" dataUsingEncoding:NSUTF8StringEncoding];

        r->stage = "sign";
        signature = SecKeyCreateSignature(key, alg, (__bridge CFDataRef)message, &error);
        if (!signature) return NO;

        r->stage = "verify";
        if (!SecKeyVerifySignature(pub, alg, (__bridge CFDataRef)message, signature, &error))
            return NO;

        r->stage = "negative";
        if (SecKeyVerifySignature(pub, alg, (__bridge CFDataRef)changed, signature, &error))
            return NO;
        // An unrelated verifier failure is not proof of a signature mismatch.
        if (!error || !CFEqual(CFErrorGetDomain(error), kCFErrorDomainOSStatus) ||
            CFErrorGetCode(error) != errSecVerifyFailed) return NO;
        CFRelease(error);
        error = NULL;
        r->stage = "ok";
        return YES;
    } @finally {
        if (signature) CFRelease(signature);
        if (pub) CFRelease(pub);
        if (key) CFRelease(key);
        if (error) {
            NSError *failure = CFBridgingRelease(error);
            if ([failure.domain isEqualToString:NSOSStatusErrorDomain])
                r->domain = "osstatus";
            else if ([failure.domain isEqualToString:@"CryptoTokenKit"])
                r->domain = "ctk";
            else
                r->domain = "other";
            r->code = failure.code;
        }
    }
}

static BOOL probe(const char *mode, BOOL enclave, BOOL withACL) {
    printf("NETFIX_KEY BEGIN mode=%s\n", mode);
    fflush(stdout);
    Result r = {"exception", "none", "unknown", 0};
    BOOL ok = NO;
    @try {
        @autoreleasepool {
            ok = exercise(enclave, withACL, &r);
        }
    } @catch (id ignored) {
        r = (Result){"exception", "none", "unknown", 0};
        ok = NO;
    }
    printf("NETFIX_KEY RESULT mode=%s stage=%s domain=%s code=%ld token=%s\n",
           mode, r.stage, r.domain, r.code, r.token);
    fflush(stdout);
    return ok;
}

int main(void) {
    puts("NETFIX_KEY READY");
    fflush(stdout);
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
        if (!probe(modes[i], i == 2 || i == 3, i == 1 || i == 3)) passed = 0;
    }
    puts("NETFIX_KEY DONE");
    fflush(stdout);
    return passed ? 0 : 1;
}

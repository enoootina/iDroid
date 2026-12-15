// SPDX-License-Identifier: GPL-3.0-or-later
// Query availability only. No UI, authentication attempts or key operations.
#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#include <stdio.h>
#include <unistd.h>
int main(void) {
    @autoreleasepool {
        for (int i=0; i<400; i++) {
            if (!access("/private/var/idroid/home-ready", F_OK)) break;
            sleep(1);
        }
        if (access("/private/var/idroid/home-ready", F_OK)) return 1;
        for (int i=0; i<2; ++i) {
            LAContext *context = [LAContext new];
            NSError *error = nil;
            BOOL available = [context canEvaluatePolicy:i ? LAPolicyDeviceOwnerAuthenticationWithBiometrics :
                                  LAPolicyDeviceOwnerAuthentication error:&error];
            printf("policy=%d available=%d local=%d code=%ld\n",i,!!available,
                   !![error.domain isEqualToString:LAErrorDomain], (long)error.code);
            fflush(stdout);
            [context invalidate];
        }
    }
    return 0;
}

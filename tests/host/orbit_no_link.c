// SPDX-License-Identifier: GPL-3.0-or-later
// Host regression fixture: model the Android app prohibition on hard links.
// Scope this shim to the Java file persistence tests only.
#include <errno.h>
#include <unistd.h>
int link(const char *source, const char *target) {
    (void)source;
    (void)target;
    errno = EACCES;
    return -1;
}
int linkat(int oldfd, const char *source, int newfd, const char *target, int flags) {
    (void)oldfd;
    (void)newfd;
    (void)flags;
    return link(source, target);
}

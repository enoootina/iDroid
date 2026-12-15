// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef NETFIX_LOCKS_H
#define NETFIX_LOCKS_H

// Darwin arm64 LP64 public interfaces (stdlib.h, unistd.h, stdio.h,
// sys/fcntl.h and sys/errno.h). Flag and errno values from XNU bsd/sys/
// {fcntl,errno}.h, also in kernel/darwin.h. EWOULDBLOCK aliases EAGAIN.
// On Darwin arm64 the fixed flags parameter goes in w1. Only the optional
// creation mode belongs in the variadic stack arguments.
extern int mkstemp(char *), open(const char *, int, ...), close(int), unlink(const char *);
extern long read(int, void *, unsigned long), write(int, const void *, unsigned long);
extern long long lseek(int, long long, int);
extern int *__error(void);
extern int printf(const char *, ...), fflush(void *);

static int netfix_test_locks(void) {
    enum {
        rw = 2, nonblock = 4, shared = 0x10, exclusive = 0x20,
        nofollow = 0x100, truncate_file = 0x400, would_block = 35, seek_set = 0,
        common = nofollow | nonblock, contender = common | rw | exclusive | truncate_file
    };
    // One invocation per probe process. Keep the original descriptor open
    // throughout so reads check the inode that mkstemp actually created.
    static char path[] = "/private/var/idroid/netfix-lock-XXXXXX";
    const char *stage = "create";
    int code = 0, ok = 0, first = -1, second = -1, writer = -1;
    char byte = 0;
    int seed = mkstemp(path);
    if (seed < 0) goto failed;
    stage = "write";
    long n = write(seed, "L", 1);
    if (n < 0) goto failed;
    if (n != 1) goto done;

    stage = "first";
    first = open(path, common | shared);
    if (first < 0) goto failed;
    stage = "second";
    second = open(path, common | shared);
    if (second < 0) goto failed;
    for (int i = 0; i < 2; ++i) {
        stage = i ? "single" : "both";
        writer = open(path, contender);
        // Distinguish an unexpected descriptor from missing errno (0) or
        // a different Darwin errno (>0) without emitting a descriptor value.
        if (writer >= 0) {
            code = -1;
            goto done;
        }
        code = *__error();
        if (code != would_block) goto done;
        code = 0;
        stage = "preserve";
        if (lseek(seed, 0, seek_set) < 0) goto failed;
        n = read(seed, &byte, 1);
        if (n < 0) goto failed;
        if (n != 1 || byte != 'L') goto done;

        stage = "release";
        int *held = i ? &second : &first;
        int result = close(*held);
        *held = -1;
        if (result < 0) goto failed;
    }

    stage = "exclusive";
    writer = open(path, contender);
    if (writer < 0) goto failed;
    stage = "truncate";
    if (lseek(seed, 0, seek_set) < 0) goto failed;
    n = read(seed, &byte, 1);
    if (n < 0) goto failed;
    if (n != 0) goto done;
    stage = "ok";
    ok = 1;
    goto done;

failed:
    code = *__error();
done:
    if (seed >= 0 && unlink(path) < 0) {
        code = *__error();
        stage = "unlink";
        ok = 0;
    }
    if (first >= 0) close(first);
    if (second >= 0) close(second);
    if (writer >= 0 && close(writer) < 0 && ok) {
        code = *__error();
        stage = "close";
        ok = 0;
    }
    if (seed >= 0 && close(seed) < 0 && ok) {
        code = *__error();
        stage = "close";
        ok = 0;
    }
    printf("NETFIX_LOCKS RESULT status=%s stage=%s code=%d\n", ok ? "ok" : "failed", stage, code);
    fflush(0);
    return ok;
}

#endif

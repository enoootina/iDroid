// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef NETFIX_HSA_CHECK_H
#define NETFIX_HSA_CHECK_H

// Mach bootstrap lookup as in tests/guest/netfix_smoke.m. Public interface
// facts from mach/task_special_ports.h, mach/mach_init.h, servers/bootstrap.h
// and dlfcn.h on Darwin. No request is sent to the service.
extern void *dlsym(void *, const char *);

static int netfix_test_hsa(void) {
    typedef unsigned Port;
    typedef int (*special_fn)(Port, int, Port *);
    typedef int (*lookup_fn)(Port, const char *, Port *);
    typedef int (*drop_fn)(Port, Port);
    void *scope = (void *)-2L;  // RTLD_DEFAULT
    const Port *self = dlsym(scope, "mach_task_self_");
    special_fn special = (special_fn)dlsym(scope, "task_get_special_port");
    lookup_fn lookup = (lookup_fn)dlsym(scope, "bootstrap_look_up");
    drop_fn drop = (drop_fn)dlsym(scope, "mach_port_deallocate");
    Port bootstrap = 0, service = 0;
    int ok = 0, code = 0;
    const char *stage = "symbols";
    if (self && special && lookup && drop) {
        stage = "bootstrap";
        code = special(*self, 4, &bootstrap);  // TASK_BOOTSTRAP_PORT
        if (!code && bootstrap && bootstrap != ~0u) {
            stage = "lookup";
            code = lookup(bootstrap, "com.apple.hsa-authentication-server", &service);
            ok = !code && service && service != ~0u;
            if (ok) drop(*self, service);
            drop(*self, bootstrap);
        }
    }
    printf("NETFIX_HSA RESULT status=%s stage=%s code=%d\n", ok ? "ok" : "failed", ok ? "ok" : stage, code);
    fflush(0);
    return ok;
}

#endif

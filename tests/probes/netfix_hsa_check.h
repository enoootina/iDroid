// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef NETFIX_HSA_CHECK_H
#define NETFIX_HSA_CHECK_H

// Mach bootstrap lookup as in tests/guest/netfix_smoke.m. Public interface
// facts from mach/task_special_ports.h, mach/mach_init.h, servers/bootstrap.h
// and dlfcn.h on Darwin. No request is sent to the service.
extern void *dlsym(void *, const char *);
extern int puts(const char *), printf(const char *, ...), fflush(void *);
typedef unsigned ProbePort;
extern ProbePort mach_task_self_;
extern int task_get_special_port(ProbePort, int, ProbePort *);
extern int mach_port_deallocate(ProbePort, ProbePort);

static void hsa_progress(const char *stage) {
    puts(stage);
    fflush(0);
}

static int netfix_test_hsa(void) {
    typedef int (*lookup_fn)(ProbePort, const char *, ProbePort *);
    void *scope = (void *)-2L;  // RTLD_DEFAULT
    hsa_progress("NETFIX_STEP symbols");
    lookup_fn lookup = (lookup_fn)dlsym(scope, "bootstrap_look_up");
    ProbePort bootstrap = 0, service = 0;
    int ok = 0, code = 0;
    const char *stage = "symbols";
    if (lookup) {
        hsa_progress("NETFIX_STEP bootstrap");
        stage = "bootstrap";
        code = task_get_special_port(mach_task_self_, 4, &bootstrap);  // TASK_BOOTSTRAP_PORT
        if (!code && bootstrap && bootstrap != ~0u) {
            hsa_progress("NETFIX_STEP lookup");
            stage = "lookup";
            code = lookup(bootstrap, "com.apple.hsa-authentication-server", &service);
            ok = !code && service && service != ~0u;
            hsa_progress("NETFIX_STEP release");
            if (ok) mach_port_deallocate(mach_task_self_, service);
            mach_port_deallocate(mach_task_self_, bootstrap);
        }
    }
    printf("NETFIX_HSA RESULT status=%s stage=%s code=%d\n", ok ? "ok" : "failed", ok ? "ok" : stage, code);
    fflush(0);
    return ok;
}

#endif

# Orbit 1.64-test bootstrap

The authenticated System-root boot path creates a fresh virtual CPU key domain for guest PID 1 before entering dyld. Linux getrandom supplies 80 bytes for five independent 128-bit keys. These stay in host-private interpreter storage. The instruction-address model uses lower 39-bit virtual addresses with instruction TBI disabled and faulting authentication. A known-answer check and positive and negative authentication checks precede publication of the context. This profile belongs to the emulator. It does not import keys from the phone or the firmware.

The bootstrap implements explicit SP/PC signing, authentication and combined return. The checked call stack independently validates each return target before the interpreter retires the instruction. DA, DB and GA have distinct key slots. The complete data-pointer instruction set and additional guest processes are outside this bootstrap. Instructions depending on unknown PACM still stop.

This CPU advertises the Darwin trap timebase through the normal commpage. It handles the absolute-time trap with the kernel's existing clock. Duo logs the first serviced clock trap, the first retired authenticated return, and any subsequent unsupported instruction independently. Absolute addresses vary with the image slide.

The QARMA primitive in kernel/duo_qarma.h is adapted from QEMU v10.1.0, target/arm/tcg/pauth_helper.c, under LGPL-2.1-or-later. The accompanying license is in docs/licenses and in the test APK. The ordinary boot path retains its existing timebase policy.

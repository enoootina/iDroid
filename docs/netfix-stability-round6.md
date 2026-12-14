# Round 6: media I/O, workqueue and service dependencies

Device evidence: db377d5, 2026-12-14 05:52 log archive. AIO syscall 319 was sampled in the hot media thread; previous BSD dispatch returned ENOSYS. This is a plausible contributor, not proof of the entire CPU loop.

Implement bounded real regular-file AIO with read/write, synchronization, completion polling/suspend/cancel and kernel-generated EVFILT_AIO for SIGEV_KEVENT. Unsupported notification modes and lio_listio remain explicit errors. Protect worker lifecycle on fork, exec and descriptor close. Add guest regression exercising actual bytes and completion.

Reset inherited workqueue event-manager busy state after fork; use actual Mach receive trailer size and keep stack-data copy within the supplied bounds. Restore original on-demand familycircled, transparencyd and networkserviceproxy definitions, validate original MachServices in firmware, and extend metadata-only lookup and socket-option diagnostics. Keep original authentication, security, entitlement and licensing checks. No account data or raw device logs are included.

Round 5 public iCloud and warm WebKit passed, while the initial synthetic form stalled. The cold WebKit gate remains unchanged. Camera format 546, ArgumentBufferTextures, storage format and kernel translation limitations remain open. Device improvement must be measured after the new build; neither service reachability nor synthetic tests prove account sign-in.

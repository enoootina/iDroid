# NetFix stability round 3

Basis: phone archive idroid-logs-20261214-042325.zip, previous build 3549743.
Keep the previous working display bridge, service restorations, memory protections,
and verified signed payload. No account impersonation or trust bypass.

Changes:
- NECP action 11 matches the 72-byte XNU statistics ABI, validating client
  and output size. A client with no available route counters has a zero record.
  Action 16's drained-wildcard ENOENT is expected (existing XNU ABI test).
- Preserve the actual socket source address if the Android prefix is unavailable;
  do not invent a prefix, broadcast address, or next hop. Ignore stale default-network callbacks.
- Preserve receive errors; provide a minimal header/trailer when an oversized
  message is discarded without MACH_RCV_LARGE. Host regression covers 48-byte input.
- Normalize supported IOSurface compression aliases to allocated linear layouts
  (upstream tiann/iDroid c7086b9, #1050); refuse unknown compressed formats.
- Restore mobileassetd and duetexpertd on demand (1fb39fb, #1048), with firmware
  migration test. This addresses missing gallery dependencies, not proof of
  resolution of the private ClockPoster ambient descriptor assertion.
- Backport demand-driven AudioTrack and audio/haptic synchronization
  (033f89cb, #1568). Preserve local peer validation.
- Lazy ADPF sessions, close/retry on error, and disconnect cleanup in the panel.
  Cap guest boot cadence at 60 Hz only if Android already reports SEVERE or worse.
- Media sampler records the syscall selector for in-flight calls, not arguments.

Remaining device-specific questions: exact mediaplaybackd spin site, assetsd
workload, private PosterBoard assertion, Bluetooth IPC failure and vendor HAL
vibration profiles, guest audiomxd waveform assertion, Metal shader semantics
and the Apple ID server response. These are not established fixed by this
patch. GPU host and guest driver assets remain unchanged and verified.

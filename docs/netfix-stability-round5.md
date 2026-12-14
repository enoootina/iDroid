# NetFix stability round 5

Basis: build 92b1695, phone archive 052219. Round 4 Test #145 passed. The previous
session was too short to rule out the delayed accountsd send failures. PosterBoard
recovery ran and the archive contains no breakpoint crashes; keep its backup.

- Restore the genuine original cloudd and amsengagementd jobs on demand, with an
  existing-root migration and checks of actual firmware MachServices/attributes.
  Round 4 logged missing cloudd for securityd (10), amsaccountsd (10), and
  identityservicesd (3), and 74 missing amsengagementd lookups from App Store.
  No modification of account credentials, device identity, trust, DRM, or service
  responses. Availability is not proof of successful authentication.
- Backport paced commpage counter (#1334) to the older kernel without changing
  assembly offsets or introducing the upstream fast-time changes. Upstream's
  counter models quiescence heuristically; the guest mapping is read-only.
  Include host fork/order/protection tests and the real dispatch_once guest test.
- Adapt #1362 to use actual RSS, RSS peak, mapped virtual pages and CPU times in
  MACH_TASK_BASIC_INFO / TASK_VM_INFO; cache self /proc reads for 50 ms.
  The Linux RSS/virtual accounting is an approximation, not an XNU memory ledger.
  Keep actual SO_NREAD/NWRITE from the earlier candidate; add Darwin SO_LINGER
  tick conversion. Do not implement policy/identity socket options as fake success.
- Rebuild host-only GPU runtime and compiler with upstream Metal2Vulkan patches
  0037–0044, including #1600's pass diagnostics and memoryless store optimization,
  #1310's YCbCr corrections, plus host Rust buffer synchronization (#1194) and
  10-bit two-plane decode. Keep the existing guest wire ABI and guest binaries;
  no upstream guest-side NEON/shared-event changes in this candidate.
  The signed baseline's driver, guest bundles and firmware helpers are verified
  byte-for-byte, and all changed native components must actually be rebuilt.

Outstanding: no final server error from AuthKit, no proof of Apple ID login,
no verified fix for the exact hot mediaplaybackd/ assetsd thread, full IPv6/Wi-Fi
emulation, the unsupported camera shader features (including format 546,
ArgumentBufferTextures and ImageblockLength), and real-world thermal/fps behavior.
Do not claim these resolved based on a successful compile. Tests must compare a
cool-phone run of comparable duration; abort at CRITICAL thermal status.

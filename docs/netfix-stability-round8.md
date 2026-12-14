# NetFix round 8: Mach receive compatibility and UI dependencies

Evidence: 2026-12-14 14:28:05 device archive, build 3ad833c. Round 7 Test 151,
APK 121, GPU patches 6 and Docker 86 passed. No ENOPROTOOPT was logged.
The remaining six delegation denials are trustd (5 SO_DELEGATED) and
nsurlsessiond (1 SO_DELEGATED_UUID). Do not manufacture another identity.
Three apsd sends failed with ambiguous disposition-or-stale after a weather
service lookup. This is correlation, not an identified failed destination.
Bluetoothd terminated at a CoreFoundation invalid-receive-name breakpoint.
141 receive port-death diagnostics include 113 Settings and 20 IDS; these
do not by themselves prove a kernel defect.

- Honor the legacy mach_msg_overwrite trap's actual receive address. Receive-only
  calls no longer read a send header. Validate complex inline descriptor lengths
  before consuming rights. Add a send-once and separate-buffer regression.
- Check live receive generations, and tag Mach readiness callbacks to reject
  stale knote reuse. An old detach cannot remove a newer hook. One hook per
  receive object is still a limitation; no claim of full Mach IPC parity.
- Match XNU right-delta validation: no new send right via mod_refs, no dead-name
  underflow or wrong type. Keep pinned kernel-object compatibility.
- Restore original on-demand biomed, spotlight.IndexAgent and StatusKitAgent
  definitions. Observed failed Settings lookups: 258 biome, 91 IndexAgent;
  IDS 2 StatusKit. Actual original job/service mappings must pass firmware
  validation. Extra daemons may increase background CPU; measure on device.
- Trace Bluetooth and distinguish missing send/send-once/receive right,
  stale generation and invalid disposition. Metadata only.
- Backport upstream iDroid #1315 (77526ed539, FengQiuFQ): bounded post-fling
  pacing, no delay during touches, no last-frame discard, same release-fence
  protocol. Host unit test covers stopped gesture and refresh period.

Still unresolved: real Apple account result, FairPlay hardware/SEP-backed
services, CommCenter and telephony hardware, camera shader features (546,
ImageblockLength, ArgumentBufferTextures, StorageTextureFormat), vendor
haptic/ADPF warnings and widget SIGKILLs outside Jetsam. Do not spoof licensing,
device identity, trust decisions or baseband. Do not call ordinary destroyed
ports errors that can be unconditionally suppressed. Surface disconnect occurred
during teardown and is not by itself a renderer failure. No raw device logs
or account information committed. All runtime effects require a new phone test.

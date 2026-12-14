# NetFix round 9: service ownership, TCP half-close, and precise IPC failures

## Evidence and limits

Input: the 2026-12-14 14:56:46 Moscow phone archive, build `31a39cc`
(PR 17 merge of `1e91db6` into `3deb69b7`), Samsung SM-F966B / Android 17.
No raw device logs, account data, firmware files, or credentials are kept here.

The core account processes start and exchange IPC: Settings reaches akd, and
akd reaches securityd, trustd, adid, and cdpd. Endpoint reachability is not an
authentication result. All 3,194 recorded bootstrap replies have `error_known=0`;
their printed default `error=0` must not be read as success. The archive has no
decoded AuthKit error or Apple HTTP response proving why sign-in fails.

Receive diagnostics contain 707 size probes with the message left queued,
63 discards in Settings (48-byte message plus 8-byte trailer into 48 bytes),
138 port deaths during waits, and 10 missing receive names. The normal size
check agrees with XNU. The 48-byte message could be a timer notification, but
the old trace lacks the metadata to identify it. Do not remove trailer checks,
shrink timer messages, or translate failed operations into success.

## Changes

### Keep Bluetooth's service alive without a guest controller

Backport [upstream #1128](https://github.com/tiann/iDroid/pull/1128),
`cc7bb9268d11bcb8ac8e94cd3c9b3ae8b9931b16`, authored by Sasavn.
Only iOS/iPadOS `/usr/sbin/bluetoothd` sees `kern.hv_vmm_present=1` and uses
its existing no-controller path. The phone trace has 21 starts and 20 normal
exits with code 1, matching the upstream restart-loop diagnosis. There is no
evidence of 20 SIGTRAP crashes in this archive. Pruning the daemon would leave
its clients retrying; retain the service instead. Android Bluetooth bridging
is outside this change.

### Drain TCP responses after peer FIN

Adapt the kernel socket-event part of
[upstream #1350](https://github.com/tiann/iDroid/pull/1350),
`21b3c049ec4dbfe36d23a17a5cd62badad89d46e`, authored by TangYuanqing.
An incoming FIN is a read-side close, not an immediate full disconnect.
Pending response bytes and the reverse direction remain usable. Preserve
generation-tagged readiness and test the actual half-closed socket behavior.
The upstream Safari failure is reproduced there; the phone archive does not
prove this was its particular Apple sign-in failure.

### Restore the service actually requested by Settings

The preparation report says a job labelled `com.apple.spotlight.IndexAgent`
is present, but runtime catalog lookup still calls the same-named service
pruned (192 Settings requests and two App Store daemon requests). A job label
is not necessarily the name of its Mach service. Resolve the exact service's
owner from the original firmware's `MachServices`, retain that real job on
demand, and migrate only an override previously forced by this project's
disabled list. Missing or ambiguous ownership is reported, not guessed.
The CI check must validate the original owner and its original definition,
not a synthetic assumption that the service and job have the same name.

### Match the bounded Mach error reply

When an oversized message is consumed, the minimal error header is 24 bytes.
If the header fits but its requested trailer does not, copy the fitting trailer
prefix and keep `MACH_RCV_TOO_LARGE`; a buffer shorter than the header remains
`MACH_RCV_INVALID_DATA`. This follows
[XNU ipc_kmsg_put_to_user](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/ipc/ipc_kmsg.c).
The implementation is independently written; no Apple source is copied.
Canary tests cover capacities 23, 24, 28, 31, 32, and 44 and exactly-once dequeue.
This separate ABI fix does not change the observed 48+8-byte discard case.

### Preserve useful diagnostics

Add message ID, sender PID, receiver kind, and port-set metadata to receive
failures, without inspecting message bodies. Give ordinary size probes their
own bounded budget so they cannot suppress a later actual receive failure.
The old akd receive budget was exhausted by 128 ordinary probes. Keep the
safe CI log filter in sync, and include the static service-state catalog in
the phone's shared ZIP to check the configuration used by that boot.

## Other observations

- Seven initial audio connection refusals are followed by AudioTrack startup;
  they do not prove a persistent audio failure.
- Three rejected GPU pipelines belong to cameracaptured. Format 546 and the
  missing Metal shader features remain unsupported; they are not established
  sign-in blockers. No fabricated GPU success or format replacement is added.
- The GPU probe log is from December 12. Its final shutdown line is not a crash
  of the December 14 phone session.
- Six SIGKILL exits include Preferences and widgets. The killing source is
  absent; all 14 sampled memory snapshots say `low_memory=0`. Do not infer OOM
  or a process leak from this archive alone.
- One nsurlsessiond socket delegation denial is a genuine permission result;
  retain it rather than invent another process identity.
- A successful APK build or synthetic guest sign-in prerequisites are not a
  real Apple Account login, password acceptance, or interactive 2FA test.

## Validation and phone check

Run the ARM64 host IPC suite, guest network regression, firmware migration
tests, actual-firmware service checks, and existing WebKit/Keychain/network
smoke gates. Build through the existing permanently signed PR 17 APK workflow.
Reused guest components must retain their exact pinned bytes; rebuild the
changed kernel, Java/JNI, and fwprep, and verify package, signer and version.

On the phone, install the new APK over NetFix Next, restart its guest session,
and test Settings sign-in and then Safari separately. Record the visible
stage/error and share logs immediately after the failure, before restarting.
The result remains unverified until the phone actually completes sign-in.

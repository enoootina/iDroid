# NetFix round 10: network handoff, IPC identity, and trustworthy smoke results

## Input and execution plan

Input: `idroid-logs-20261214-184639.zip`, exported on 2026-12-14 at
18:46:39 Moscow from Samsung SM-F966B / Android 17, APK
`0.0-experimental-gf770de7`. The archive SHA-256 is
`91d75d53865ed4ecf67ffca00b9cf522d95c5b8f33de5f2a3a123d5340f11f59`.
Only aggregate observations are recorded here; the original logs and any
account information remain outside the repository.

1. Inspect the complete archive and current branch, retaining earlier fixes.
2. Independently investigate networking, IPC, and diagnostics/smoke verdicts.
3. Reproduce concrete defects, review each other's changes, and correct review
   findings before integrating.
4. Run the original ARM64 and guest test gates, then build through PR 17's
   permanent signing workflow and verify the resulting APK.
5. Test real Settings and Safari sign-in on the phone; synthetic prerequisite
   checks do not prove an authenticated account or completed two-factor login.

## Evidence and boundaries

The account jobs are configured, and the archive shows requests between the
relevant processes. A bootstrap reply with `error_known=0` is undecoded, not
proof of success. The logs do not contain a decoded AuthKit error or Apple
authentication response that establishes the final reason for sign-in failure.

The new IPC metadata identifies the Settings 48-byte message / 8-byte trailer
discards as timer messages. XNU's timer notification contains a 24-byte header
and three 64-bit fields, so reducing the message to 40 bytes would invent a
different ABI. This round does not do that. NECP `ENOENT` for a wildcard copy
without an unread result is also an expected result, not a reason to return
false success.

Five process/stage trace budgets are exhausted during this short boot. Settings
also reaches exactly 1,024 `AUTH_LOOKUP` records. A lifetime cap therefore hides
later user attempts. Many apparent IPC errors are ordinary queued-message size
queries, which should not exhaust the real failure category.

## Changes

### Notify NECP clients when the selected IPv4 source changes

Adapt the kernel part of
[upstream commit 38f7bd9](https://github.com/tiann/iDroid/commit/38f7bd92362ca65d290ab869632f10c5fc88aa86),
authored by MSedge under GPL-3.0-or-later. A VPN or network handoff can change
the selected source address while the route remains available. Store and
compare that source as well as availability, then mark every client's result
unread. Preserve the existing shared descriptor state, locking, fork/dup
semantics, real host routing, and errors.

The extended `socktest` reproduces three failures on the old implementation:
idle monitors do not wake after the source changes, all clients do not receive
the update, and the periodic probe misses a source-only change. All three pass
after the fix. Unchanged routes remain quiet. The phone logs do not establish
that this defect caused their particular failed Apple ID attempt.

### Preserve the message sender's security identity

The security trailer's sender token was left zero-filled. On a successful
guest-message receive, fill the token from process credentials captured when
the message was queued, rather than receiver credentials or a sender's
temporary thread credential override. Kernel-generated messages have the
distinct security token `{0, 1}` and an all-zero audit token.

Cross-review also corrected a mistaken assumption in round 9: when an
oversized message is discarded without `MACH_RCV_LARGE`, XNU reconstructs a
minimal reply with a kernel trailer. It does not retain the guest sender's
audit token. Match that behavior while retaining bounded copyout and the real
`MACH_RCV_TOO_LARGE` result. The regression matrix covers both trailer formats,
guest and kernel senders, changed credentials after enqueue, and bytes beyond
the requested trailer.

This is independently implemented against the public XNU interface, including
[mach/message.h](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.1.9/osfmk/mach/message.h)
and
[ipc_kmsg.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.1.9/osfmk/ipc/ipc_kmsg.c).
No Apple implementation code is copied.

### Report the complete received Mach-port event size

On successful `EVFILT_MACHPORT` delivery, `ext[1]` must include the message and
the requested trailer. The existing direct-buffer and stack paths copied the
trailer but reported only the message size. Preserve message-only sizing for
queued `MACH_RCV_LARGE` probes, whose meaning is different.

Advance the forward automatic-buffer cursor after each message, so two ready
Mach ports cannot overwrite the same bytes. Stack delivery consumes the exact
message-plus-trailer length, without an extra eight-byte alignment requirement
that rejected an otherwise sufficient buffer. Explicit receive buffers honor
the caller's LARGE/LARGE_IDENTITY flags; automatic buffers request both as XNU
does. The linear-vector error path requires the complete minimal header and
trailer, while scalar `mach_msg` retains bounded-prefix behavior. An invalid
linear destination reports zero delivered bytes.

Guest port-set tests cover direct and automatic-buffer delivery, two distinct
messages, exact-size and insufficient buffers, and retained-versus-discarded
oversized messages.
Behavioral references are XNU
[ipc_pset.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.1.9/osfmk/ipc/ipc_pset.c)
and libdispatch
[event_kevent.c](https://github.com/apple-oss-distributions/libdispatch/blob/main/src/event/event_kevent.c).

### Keep later diagnostics visible

Replace lifetime trace caps with bounded 60-second windows. One lock-free
atomic stores the window and count, so concurrent writers cannot each reset
the allowance, and an inherited mutex cannot remain locked after fork. A stale
clock sample or a failed clock does not refill an exhausted window. Keep
existing metadata-only formats and separate ordinary `MACH_RCV_LARGE` size
queries as `ipc-probe`; their budget is independent of `ipc-error`.

### Make prerequisite test failure fail the aggregate

The guest's `NETFIX_RESULT` omitted Keychain and both WebKit page results.
Require them in the aggregate. Emit the Keychain terminal verdict exactly
once, on the waiting caller, so a late worker cannot print PASS after timeout.
The host report independently requires exactly one PASS for Keychain, WebKit,
and the aggregate, rejecting missing, failed, duplicate, or contradictory
verdicts. It reads one snapshot per poll and accepts only newline-terminated
records, so a partially written terminal marker cannot end the run early.
`NETFIX_SIGNIN NOT_RUN` remains explicit.

## Validation and packaging

Local checks completed before integration:

- 47 auth-trace checks pass, including concurrent admission, rollover, stale
  timestamps, and independent error/probe budgets.
- Eight Python report-regression tests pass, including Keychain failures hidden
  by an old aggregate, missing markers, duplicates, late PASS after timeout,
  and partially written terminal records.
- The socket suite passes 50/50 after the change; the same new suite against
  the old implementation fails exactly the three source-change cases.
- The new sender-identity cases expose 12 assertion failures on the old
  implementation. The final IPC suite passes 204 assertions, including the
  new linear-copyout cases and existing receive/rights/semaphore cases. Its
  x86 reproduction uses the same restricted portability approach.

The socket reproduction uses a scratch-only x86 portability adapter for the
unused ARM context accessor and ARM timer instructions. Production ARM code
is unchanged by that adapter. It does not replace the original ARM64 CI tests.
Guest Objective-C and real firmware tests still require the Actions iOS SDK
and ARM64 execution environment. Record their actual outcome with the APK;
do not infer it from local tests or a successful packaging job.

The payload reuse policy adds only reviewed kernel headers, tests, and this
document. Changed kernel and app/native components are rebuilt; unchanged
guest drivers and bundles must retain the pinned base bytes. Package identity,
version increase, signer, rebuilt components, and unchanged payload hashes
remain mandatory checks. No change to firmware trust, account entitlements,
credentials, or authentication result is used to make a test green.

## Still unverified on the phone

Real Apple Account sign-in remains unverified. Four camera pipeline refusals
are still visible in this archive (format conversion, argument-buffer textures,
missing storage-texture information, and a further compute pipeline). The
corresponding Metal translator support is not established by this round's
network/IPC fixes. No fabricated GPU result is returned to hide these failures.
The December 12 GPU probe file is older than this boot and must not be used as
evidence of a new December 14 crash. Initial audio connection retries are
followed by AudioTrack startup.

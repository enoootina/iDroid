# Native Apple Account test checkpoint — 2026-12-14

## Runtime and source provenance

[Actions run 49364353810](https://github.com/enoootina/iDroid/actions/runs/49364353810)
booted the real iOS userland through `/sbin/launchd` on Linux ARM64, using CPU
rendering and the native iDroid panel. Settings, SpringBoard, and the original
authentication services ran inside this system; the test did not use a website
as a substitute for Settings.

The runtime used pinned production
[`1628020cfbb4b03aced63801fdbab3faf3dd5dfe`](https://github.com/enoootina/iDroid/commit/1628020cfbb4b03aced63801fdbab3faf3dd5dfe).
The installed phone APK was built from
[`f59659432b5c837c5cdd6b1d0910938aba45533a`](https://github.com/enoootina/iDroid/commit/f59659432b5c837c5cdd6b1d0910938aba45533a).
Both commits have the identical source tree
`47081caa41d530e7f1ed502f7cf16f162715474f`. This establishes source equivalence;
this run did **not** execute or test that APK on the phone. Android, GPU, and
phone-specific behavior remain separate verification targets.

## Observed native result — baseline

The actual UI path was **Settings → Apple Account → Sign in Manually → email →
password → submit**. The round 11 screenshot, taken after submission and a
three-second wait, showed **“Verification Failed” / “An unknown error occurred.”**
No authenticated account or completed two-factor flow was demonstrated.

The table references line numbers in the private `round-0011/boot-tail.log`.
Times are bounds from adjacent `AUTH_TRACE` records: `CLOCK_MONOTONIC` milliseconds
on the host, **not guest uptime or wall-clock timestamps**. Repeated key failures
span the provisioning exchange, so their intervals overlap other rows.

| Stage | Observed code or result | Log lines | Trace time, ms |
| --- | --- | --- | --- |
| ADI routing lookup and immediate retry | `ADIGetIDMSRouting`: `-45059`; `AKAnisetteError -8025`, underlying `AKUnderlyingADIErrors -45059` | 97324, 97334, 97425 | 1325402–1325403 |
| Three key-generation failures | `SecKeyCreateRandomKey`: `NSOSStatusErrorDomain -26276`, underlying `CryptoTokenKit -2` | 99422, 99644, 102054 | 1325432–1325855 |
| DeviceIdentity and attestation failures following those calls | `com.apple.MobileActivation.ErrorDomain -1`, wrapping the key-generation error | 99441, 99490; 99673, 99730; 102066, 102098 | 1325432–1325855 |
| Start-provisioning response | HTTP `200` | 101755 | 1325631–1325635 |
| ADI provisioning start | `ADIProvisioningStart` recorded | 101831 | 1325636–1325638 |
| ADI provisioning end | `ADIProvisioningEnd`: `-43004` | 103735 | 1325876 |
| Anisette provisioning failure | `AKAnisetteError -8004`, underlying `AKUnderlyingADIErrors -43004` | 103801, 103812, 103840 | 1325876–1325880 |
| Request construction | Unable to append a header because of the same Anisette error | 103849 | 1325876–1325880 |
| Terminal auth-mode completion | `AKAuthenticationError -7010`, underlying `AKAuthenticationServerError -22410`, in `AKAuthModeController fetchAuthModeWithContext:client:completion:` | 104840, 104846 | 1326047–1326069 |

HTTP `200` belongs only to **start provisioning**. A separate final auth-mode
HTTP status was not recorded. The terminal NSError agrees with the visible
failure, but does not establish an incorrect password or successful password
verification. The log directly connects failed Anisette provisioning to the
header-construction failure; it does not yet prove that the CTK error is the
sole cause of every later failure.

## Targeted follow-up

[Run 49369821366](https://github.com/enoootina/iDroid/actions/runs/49369821366)
repeated the manual sign-in form transition on unchanged pinned production with
`--only akd,adid,ctkd,securityd,mobileactivationd`. No email or password was entered.
The following references are to its private `round-0004/boot-tail.log`.

| Stage | Observed result | Log lines |
| --- | --- | --- |
| Context connection | CoreAuthentication lookup, then `connectToExistingContext` | 52169, 52187 |
| IOKit lookup | `AppleCredentialManager` matching returns zero services | 52191, 52193 |
| Context creation | LocalAuthentication `-10`, description `ACMContextCreate failed: -5` | 52214, 52226, 52238 |
| Context export | `externalizedContext` returns `0`; `LAContext.externalizedContext` fails | 52243, 52249 |
| Key generation | `SecKeyCreateRandomKey -26276`, underlying CTK `-2`, description `LAContext.externalizedContext failed` | 52316 |

This reproduces the baseline pre-credential key failure and narrows CTK `-2` to
the LA/ACM context path. The missing IOKit service match is more specific than a
missing launchd daemon; the trace does not establish that a launchd job is absent.

## Interpretation and remaining uncertainty

Apple DTS identifies `CryptoTokenKit -2` as
[`TKErrorCodeCommunicationError`](https://developer.apple.com/forums/thread/820659);
the corresponding [Apple API documentation](https://developer.apple.com/documentation/cryptotokenkit/tkerror/code/communicationerror)
describes a communication error. CTK bootstrap lookup returned a descriptor and
the trace included an exchange with its service. The follow-up now exposes its
inner LAContext failure. No explicit `AppleCredentialManager` implementation was
found in reviewed `kernel`, `tools/fwprep`, or `guest` sources; compare registry
publication (`tools/fwprep/registry.go:390–400`) and IOKit matching
(`kernel/iokit.cpp:2322–2330`). This does not prove an inevitable hardware-identity
block or a working attestation certificate.

No authoritative public definition was established for the private ACM/ADI/AuthKit
codes above. Their associations with `ACMContextCreate`, `ADIGetIDMSRouting`, `ADIProvisioningEnd`,
and auth-mode completion come from these runs. Third-party issue reports are not
an error-code specification or proof of this failure's cause.

The repository retains the original `adid` and `ctkd` jobs on demand
(`tools/fwprep/launchd.go:342–354`). Existing smoke checks compare original job
definitions and perform service lookups; they do not prove ADI provisioning.
No independent ADI provisioning implementation was found in the reviewed
`kernel`, `tools/fwprep`, or `guest` sources. The firmware did attempt its own
immediate retry and provisioning path, which ended with the errors above.

Baseline noise includes Settings search/index errors and `NSCocoaErrorDomain
4099` for unrelated policy/haptic services. Existing-account/keychain errors
`-7023` and `-25300` also occurred before password submission. They are not
independent evidence of rejected credentials. The key/Anisette chain was already
reproduced in round 5 at the manual sign-in form, before credentials were entered.

## Gates and cleanup

- **Native sign-in (baseline): FAILED** at the observed auth-mode stage.
- **Native sign-in (follow-up): EXTERNAL_CONTROL_NOT_VERIFIED**; no credentials submitted.
- **Full guest/ABI gate: NOT_RUN** by these runtime workflows. A successful build,
  panel capture, or Actions harness result does not mean sign-in succeeded.
- **Baseline cleanup: PASS** after the sequence 12 stop request and final supervisor result.
- **Follow-up cleanup: PASS** after the sequence 5 stop request and final supervisor
  result; no `unfinished_sequence` remained.

The follow-up added diagnostic evidence; sign-in remains unresolved and no new
APK was produced.

No account values, passwords, device identifiers, keys, raw payloads, logs, or
screenshots are copied into this checkpoint. The original evidence remains
private; transferred diagnostic results are encrypted.

## Opt-in ACM audit endpoint

[Run 49385303863](https://github.com/enoootina/iDroid/actions/runs/49385303863)
used diagnostic source `30ec67037ee87c204904e41f757d0cc40820cc6b` and harness
`cf15a26ac893a2e65be91606fcb460ebd4056fe7`. Unlike the baseline, this explicitly
enabled an in-memory AppleCredentialManager endpoint. Opening a diagnostic
connection succeeds, but every external method and trap returns
`kIOReturnUnsupported`; no context, key, credential, or successful authentication
was implemented. The diagnostic kernel passed its separate ARM64 IOKit checks in
[build run 49378566808](https://github.com/enoootina/iDroid/actions/runs/49378566808).

The real UI reached Settings, Apple Account, and the manual sign-in form. No
email or password was entered. The private final log establishes the following:

| Boundary | Observation | Private final-log lines |
| --- | --- | --- |
| Service lookup | AppleCredentialManager matching now returns one service | 20399, 20401 |
| Candidate context request | Selector 0, no scalars or OOL input, 8 inline input bytes, 21-byte inline output capacity | Retained metadata prefix |
| Native context failure | `ACMContextCreate failed: -536870201`, the signed value of the endpoint's `kIOReturnUnsupported` | 55711, 55733 |
| Key failure | CTK `-2` still wraps `LAContext.externalizedContext failed`; SecKey reports `-26276` | 55817 |
| Provisioning failure | `ADIProvisioningEnd -43004` remains present | 56668 |

This confirms that the native context path reaches the new endpoint. It does not
establish a working context or prove that resolving this boundary alone will fix
provisioning. The output size is a capacity requested by the caller, not evidence
for the semantics of response fields. The old metadata recognizer required zero
bytes at header offsets 5–7, so these requests remained `candidate_command=unknown`.
The reference ABI calls those bytes padding/sub-flags, and its host fixture has a
nonzero byte; therefore `unknown` cannot exclude its candidate create opcodes.
The bounded recognizer was corrected separately, without logging those bytes or
changing any command result, in `c9656d11f7c0bd515e6d04e604852e777276eadd`.

The five control batches completed. The independently decrypted final result
reported **cleanup PASS**, with no unfinished sequence. Sign-in remains
**EXTERNAL_CONTROL_NOT_VERIFIED** for this account-free run; no APK was produced.

The earlier audit run 49379451186 timed out waiting for Settings despite observing
the home marker; its public supervisor log reported cleanup PASS. Its private
evidence was not recovered, so the cause of that intermittent readiness failure
is not established. Bootstrap publication was moved before readiness to permit
an encrypted recovery round. A subsequent harness revision initially failed
workflow validation because `wait` does not accept `if`; the minimal correction
preserved its documented unconditional cleanup behavior before the run above.

## Corrected command observation

[Run 49388388060](https://github.com/enoootina/iDroid/actions/runs/49388388060)
used source `c9656d11f7c0bd515e6d04e604852e777276eadd` and harness
`7f0086449d2757f98af974f80693cfe3445c5f91`. The native UI again reached the manual
Apple Account form without entering credentials. Its corrected bounded metadata
identified ten selector-0 requests with command byte **0x24**, inline input8,
inline output capacity21, and no scalar or OOL buffers. The request header matched
the candidate `DRCS` marker. Values at header offsets5–7 were not recorded.

Other observed request shapes included candidate0x19 (inline12/capacity128) and
candidate0x1a (inline16/OOL output capacity8192), plus selector2 with one scalar
output. These observations do not establish the semantics of response fields.
The private final log still contains `ACMContextCreate failed: -536870201`
(line81528), the CTK/LAContext key failure (line81604), and ADI provisioning
failure (line82431). The endpoint still rejected every method.

All three control batches completed; the independently decrypted final result
reported **cleanup PASS**, with no unfinished sequence. This trace confirms the
specific request to target in an isolated empty-context experiment. It does not
establish successful sign-in, a working credential, or an APK fix.

## Empty-context native result — 2026-12-15

[Runtime 49423757248](https://github.com/enoootina/iDroid/actions/runs/49423757248)
used source `28524420a2b96f39a2a597dae4aeacab1cc3cb49` (tree
`cf34774805b5fdd1a470ed45059cad2abb08cd99`) and harness
`8c14659bb6f588258023d7fb8d2c2047f610c328`. Its isolated context kernel passed
the real ARM64 core, bridge and IOKit checks in
[build 49423222211](https://github.com/enoootina/iDroid/actions/runs/49423222211).

The live panel reached Settings and the manual Apple Account form with empty
fields. No account data was submitted. Retained metadata positively records
selector-0 Create `0x24` (inline8/capacity21) returning success, followed by
GetExternalForm `0x13` (inline24/capacity0) returning `kIOReturnUnsupported`.
Owner Delete `0x02` (inline24/capacity0) also succeeded. This establishes that
the native client advanced beyond creation; it does not establish a working
export, key, credential or account session.

At the manual form, private round-0004 evidence still shows
`LAContext.externalizedContext failed`, CTK `-2`, `SecKeyCreateRandomKey -26276`,
and `ADIProvisioningEnd -43004` / `AKAnisetteError -8004`. The export boundary is
therefore the next confirmed compatibility defect. The absence of a particular
error in a bounded tail alone is not treated as proof of success.

All five control batches completed. The independently decrypted final report
confirmed `cleanup: PASS` and `unfinished_sequence: null`. Native sign-in remains
`EXTERNAL_CONTROL_NOT_VERIFIED`; no account attempt or APK update was performed
by this run.

The narrow follow-up
[`2b432944ec213c22689f366985066fd161b360a0`](https://github.com/enoootina/iDroid/commit/2b432944ec213c22689f366985066fd161b360a0)
implements only that observed GetExternalForm shape, requiring an existing live
context owned by the caller and returning empty MIG outputs. Import, credential,
policy, key and attestation operations remain unsupported. Its
[ARM64 build and tests](https://github.com/enoootina/iDroid/actions/runs/49425261067)
passed. The next native checkpoint below distinguishes accepted export from
readiness and actual sign-in.

The separate full guest/ABI rerun of production Test155 again ended before
guest-build acquired an Xcode runner. It does not validate these experimental
changes or prove that the corrected production guest tests pass.

## Accepted export and a later CTK crash loop — 2026-12-15

[Runtime 49425626695, attempt 1](https://github.com/enoootina/iDroid/actions/runs/49425626695)
used source `2b432944ec213c22689f366985066fd161b360a0` (tree
`11021ccd49678185c60d674664e7eed9704f5cb0`) and harness
`8556caf1f3272fb3dfee9f899605e20a5979b179`. Native metadata positively records
Create `0x24`, GetExternalForm `0x13`, and owner Delete `0x02` returning success.
Import `0x25`/`0x12` was not observed, so this run does not justify adding it.

This run did not reach Settings. The panel remained on the Apple boot logo;
the 300-second readiness gate failed. The recovery command captured the panel
and stopped the session. Public verdicts were `BOOT PROCESS_STARTED`,
`PANEL CAPTURED`, `HOME_SIGNAL NOT_OBSERVED`, `SETTINGS_REQUEST NOT_RUN`,
`SETTINGS_PROCESS NOT_OBSERVED`, and `PROBE INCOMPLETE`.

The private round-0001 trace records five repeated `ctkd` exception groups
with the static reason **`Unexpected aks_key_type 0`**. Nearby direct writev
records name `ctkd`; the guest PID changes between the groups. Their exception
lines are 51181, 57731, 62286, 65392, and 67719. The events occur between
00:08:47 and 00:13:38 UTC, or 03:08:47–03:13:38 Europe/Moscow. This is evidence
of a restarting CTK service, rather than only a missing readiness marker.

Before each group, the old IOKit log records the same fixed request metadata:
AppleKeyStore, connection type0, selector43, one input scalar, 132 input bytes,
no output scalars or inline bytes, and OOL output capacity32768. The reviewed
source has no implementation of this method and reaches its generic
accepting/zero-output success path. The old trace does not provide an explicit
method-result/role pair, so the exact causal relationship with the assertion
remains a hypothesis to test with a targeted status trace. No raw request,
response, address, handle, key, certificate or device identifier is recorded here.

A legitimate next correction is to report an unsupported unimplemented method,
not to invent a nonzero key type or a reference key. Apple XNU's public
[IOReturn.h](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.1.9/iokit/IOKit/IOReturn.h)
and [IOUserClient.cpp](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.1.9/iokit/Kernel/IOUserClient.cpp)
define and use `kIOReturnUnsupported` for missing external methods. This does
not establish the private meaning of selector43 or provide SEP/attestation
implementation. Whether a correct error stops the CTK crash loop requires a
new native run.

The independently decrypted final report confirmed `cleanup: PASS`, captured
frame, and `unfinished_sequence: null`. The Actions job ended `failure` because
readiness and the background probe were incomplete; its private-state removal
step succeeded. No account data was entered, and sign-in remains
`EXTERNAL_CONTROL_NOT_VERIFIED`. The export experiment has not been shipped
as a phone APK.

The next diagnostic source
[`6ebe6595c3a2c801c209354d18bcce6c160833f2`](https://github.com/enoootina/iDroid/commit/6ebe6595c3a2c801c209354d18bcce6c160833f2)
(tree `b96fd1c4420930417f5ae499869d5def3b4f6fce`) rejects selector43 before
any generic OOL access in the opt-in experiment. It also rejects malformed
AppleKeyStore type0 method envelopes, and adds bounded, fixed IOKit metadata
with the selected dispatch, client type, handler and final status. This source
passed [ARM64 build and IOKit checks 49429393545](https://github.com/enoootina/iDroid/actions/runs/49429393545).
The new runtime pin is intended to test whether that correct error prevents
the CTK restart loop; native readiness, key generation and sign-in are still
separate unverified outcomes at this checkpoint.

## Native result with the correct AKS error — 2026-12-15

[Runtime 49429815919, attempt 1](https://github.com/enoootina/iDroid/actions/runs/49429815919)
used diagnostic source `6ebe6595c3a2c801c209354d18bcce6c160833f2` and harness
`cb87e1ad77aea2f98fe7b0e37edcb0f3e50213e0`. The exact source tree is
`b96fd1c4420930417f5ae499869d5def3b4f6fce`. The pinned kernel SHA256 is
`17048ac0946ee197b1d75b049f5b634433f946bac9c2c509dbebb2719f471bf6`;
its ARM64 build and IOKit checks passed in run 49429393545.

This time the native readiness gate passed. The panel reached Settings/Wi-Fi,
the Apple Account entry screen and the manual sign-in form. The email field
was empty and Continue was inactive, as expected before input. No account data
was entered and no completed sign-in or two-factor exchange was demonstrated.
The Actions result `success` refers to this diagnostic execution and cleanup.

The new metadata positively associates the observed AppleKeyStore type 0,
selector 43 request with `ctkd`. It records the exact 1-scalar/132-inline-byte
input, no inline or scalar output, OOL output capacity 32768, handler
`unsupported`, and status `0xe00002c7`. The same CTK process handled multiple
such requests. The prior `Unexpected aks_key_type 0` exception was not present
in the retained evidence; the successful native UI progression provides an
additional positive result beyond that bounded absence. ACM Create and Export
also returned success in the actual guest.

The private round-0004 log contains three repeated chains:

| Stage | Observed result | Private log lines |
| --- | --- | --- |
| AppleKeyStore dispatch from CTK | type 0/selector 43, `kIOReturnUnsupported` (`0xe00002c7`) | 89843, 90669, 93021 |
| Key generation | `SecKeyCreateRandomKey -26275`, wrapping `CryptoTokenKit -3`; the static failure description carries `AKSError -536870201`, the signed form of the same IOKit status | 89913, 90757, 93097 |
| DeviceIdentity reference key | `com.apple.MobileActivation.ErrorDomain -1`, describing failure to create a reference key, with the same nested key-generation error | 90330, 91178, 93389 |
| Attestation-data request | The same nested reference-key error accompanies the data failure | 93430 |
| ADI provisioning | `ADIProvisioningEnd -43004` | 94644 |
| Anisette wrapper | `AKAnisetteError -8004`, underlying `AKUnderlyingADIErrors -43004` | 94830, 94836 |

The nested errors establish the key-generation to DeviceIdentity/attestation-data
failure chain. Matching status and repeated adjacent dispatch support the
selector 43 association, though there is no end-to-end operation identifier.
The ADI failure occurs during the same provisioning attempt but does not contain
a nested link to the CTK/DeviceIdentity error. Its exclusive cause is therefore
not established, and implementing selector 43 alone cannot be claimed to fix ADI
or complete Apple Account authentication.

The bounded IOKit prefix preserves the first matching request shape even after
tail eviction and deduplicates shapes without considering PID. It must not be
used to count unique calls or process restarts. The row above uses the three
separate later trace occurrences, not the extra retained-prefix copy.

Five control batches completed. The independently decrypted final report
confirmed `cleanup: PASS`, `unfinished_sequence: null`, and
`signin: EXTERNAL_CONTROL_NOT_VERIFIED`. The runner's private-state and firmware
removal step also succeeded. No new APK was produced; the phone build remains
separate from this default-off diagnostic experiment.

### Remaining implementation boundary

The explicit error fixes an incorrect success response; it does not implement
the missing key operation. The reviewed open Apple Security implementation
selects CTK when `kSecAttrTokenID` is set and returns failure when key creation
fails; its software-key generation is a separate branch, not an automatic retry
([SecKey.m, pinned source](https://github.com/apple-oss-distributions/Security/blob/db15acbe6a7f257a859ad9a3bb86097bfe0679d9/OSX/sec/Security/SecKey.m)).
This is a fact about that published implementation, not proof that every Apple
Account path requires a Secure Enclave or BAA.

A targeted check of other open compatibility projects found interface clues but
no verified replacement provider. [s8-ios documents selector 43 as the DER-based
`aks_ref_key_*` family](https://github.com/WiktorWdowiak/s8-ios/blob/ca6b8951adb3ca1409a528548a8f94794a6981a0/docs/ios27/KEYSTORE.md)
and leaves it unsupported; [PureDarwin PDKeyStore](https://github.com/PureDarwin/PureDarwin/blob/e708b7645c2c8625916f56d27a3414cde4d1e530/src/Kernel/Extensions/PDKeyStore/PDKeyStore.cpp)
does not implement it; [Darling libaks](https://github.com/darlinghq/darling/blob/1995c3d11a57c2d3b646a0b67f9111f7f9e75a0d/src/libaks/libaks.c)
leaves reference-key creation/reopening/public-key functions as stubs. These
sources do not supply a verified complete wire contract, real compatible key
lifecycle/signing implementation, or Apple Account sign-in proof. No code,
synthetic certificate, identity or authentication result was imported from them.

The current confirmed boundary is the missing reference-key path required by
the observed native DeviceIdentity request. The complete sign-in goal remains
unresolved; this checkpoint does not label the account credentials invalid or
claim that a valid software P-256 key alone would satisfy attestation.

### Separate FairPlay service observation

In each of the following six native traces, the guest queried the IOKit provider
class `com_apple_driver_FairPlayIOKit` twice before `ADIProvisioningEnd -43004`.
Both queries returned zero matching services in each trace. In this kernel the
number after the IOKit match message is the length of the result list.
The baseline capture included an actual form submission. The last five
were gathered before entering any account data.

| Native run | Private capture | Matching-service query lines | ADI end error line |
| --- | --- | --- | --- |
| [49364353810](https://github.com/enoootina/iDroid/actions/runs/49364353810) | round 11 | 103720, 103721 | 103735 |
| [49369821366](https://github.com/enoootina/iDroid/actions/runs/49369821366) | round 4 | 55381, 55398 | 55448 |
| [49385303863](https://github.com/enoootina/iDroid/actions/runs/49385303863) | final | 56602, 56619 | 56668 |
| [49388388060](https://github.com/enoootina/iDroid/actions/runs/49388388060) | final | 82358, 82375 | 82431 |
| [49423757248](https://github.com/enoootina/iDroid/actions/runs/49423757248) | round 4 | 62093, 62110 | 62157 |
| [49429815919](https://github.com/enoootina/iDroid/actions/runs/49429815919) | round 4 | 94579, 94596 | 94644 |

In the last five captures the nearest surrounding Mach traps on each side
of both queries identify the main thread of `adid` by comparison with the
host PID in its trace. Each lookup is followed by a matching-services reply
for MIG 2881. The baseline lacks that detailed attribution. This repeated
ordering is evidence of an unmet service lookup. It does not establish that
a missing driver is the source of the private ADI error. A user-space launchd
job cannot supply an absent kernel driver just by being enabled.

The last capture also reports missing device identifiers and an absent ADI
state file on a fresh data volume. The observed read attempts do not request
creation. They do not prove that a write failed. The evidence does not justify
changing identifiers, fabricating service matches or reporting authentication
success.

## Isolated P-256 comparison, 2026-12-15

The native Settings trace recorded a reference-key creation failure. To distinguish
a general signing failure from a token-specific failure, this branch compares
temporary P-256 keys in a single guest process. Each case uses the public
Security API and requests nonpersistent public and private keys. The first
protected case asks for the Secure Enclave token with an access control
object for private key usage while unlocked on this device. The guest
command runs as mobile without any Apple Account credentials or privileged
entitlements.

Success for each path requires the expected token attribute, a public key,
a signature over a fixed test message, verification of that signature, and
rejection of a changed message with the expected OSStatus verification error.
Absence of the requested token, a crash or a missing result cannot pass.
The host accepts only the expected sequence of fixed fields. Guest logs, key
bytes, signatures and firmware are excluded from the uploaded artifact.

The [Linux LLVM build](https://github.com/enoootina/iDroid/commit/e1d8c6fe37f8f7519a5e0e4dc2cde7ea905ddf29)
is a separate C implementation of the comparison. Linux builds the small
arm64 iOS executable using only public interface declarations. The libraries
that perform the operations are the guest CoreFoundation and Security
frameworks on the same fresh iOS 27.2.1 root. The full Xcode guest/ABI
suite and the Android APK build remain separate checks.

### Execution and a host-side correction

GitHub queued [the macOS build](https://github.com/enoootina/iDroid/actions/runs/49436691210)
on `macos-26` from 01:16:05 to 01:31:06 UTC. The job was cancelled with zero
steps and no assigned runner. Three attempts of the separate
[full Test 155](https://github.com/enoootina/iDroid/actions/runs/49343943727)
on `xcode-27` each had the same 901-second interval and no executed guest-build
steps. The metadata does not establish a reason for the allocation failure.

[The first LLVM run](https://github.com/enoootina/iDroid/actions/runs/49437704014)
built the command and prepared iOS. The host poller stopped during the first
second of guest boot with a missing file. The pre-created status file under
`/private/var/tmp` was no longer present when polled. This did not measure
either key operation. [The next revision](https://github.com/enoootina/iDroid/commit/506646d5e3bae6bcd9ef6e7c524d26f3f36cfd15)
uses the directory of iDroid's own startup marker, allows absent markers
during the bounded wait and continues to reject symlinks, oversized reads
and malformed results. Host tests cover this case.

### First completed key comparison

[Run 49438649432](https://github.com/enoootina/iDroid/actions/runs/49438649432)
verified both pinned input artifacts, booted the guest, saw securityd and
the command running, and observed the Home Screen marker. The host started
the comparison 105 seconds after launching the guest.

| Case | Result |
| --- | --- |
| Software, default access | All checks passed, no token |
| Secure Enclave, explicit access control | Creation failed, OSStatus `-26275`. There was no key to inspect |

In the shared comparison window, the kernel recorded two unsupported
AppleKeyStore type 0 selector 43 calls with 132 inline input bytes. There
had already been six before the window, so the aggregate cannot identify
the caller. The error code agrees with the Settings trace. Both the choice
of token and the access control parameter differed in this first pair.

The comparison exited with status 1 because both cases must pass for success.
The runner confirmed zero remaining guest processes and removed the disposable
root. The sign-in field was `NOT_RUN`.

### Isolating the access control parameter

[The four-case revision](https://github.com/enoootina/iDroid/commit/19bf951c574c41016e46fad8e1562aa62ed10320)
tests each provider twice, once with its default access parameters and once
with the same explicit access control object. For a transient software key,
accepting that parameter cannot demonstrate enforcement of a storage policy.
The experiment uses no pre-existing key material.

The host releases one case at a time through a separate marker and waits
for its result. It counts unsupported AppleKeyStore type 0 selector 43
messages during a one-second idle period before each case and then during
the test interval. The latter includes a short settling period. Other guest
processes are running, so neither the interval nor the 132-byte input shape
uniquely identifies the caller.

[Run 49439905303](https://github.com/enoootina/iDroid/actions/runs/49439905303/job/152186505936)
reached the readiness gate at 121 seconds with securityd and the guest
command running. All four cases reported results in the same process.

| Requested key | Explicit access control | Key result | Unsupported calls during preceding idle | During case | Of those, 132-byte input |
| --- | --- | --- | ---: | ---: | ---: |
| Software | No | Passed, no token | 0 | 2 | 2 |
| Software | Yes | Passed, no token | 1 | 0 | 0 |
| Secure Enclave | No | Creation failed, OSStatus `-26275` | 0 | 1 | 0 |
| Secure Enclave | Yes | Creation failed, OSStatus `-26275` | 0 | 1 | 1 |

Both software cases created keys, signed the test input, verified it, and
rejected the modified message. Both token requests failed in
`SecKeyCreateRandomKey`, before token inspection or signing. Adding the
explicit access control parameter did not change either provider's outcome.
Calls also occurred in an idle interval and during a successful software
case. The counter alone cannot tie a particular dispatch to this process.

Apple's [Secure Enclave key documentation](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave)
distinguishes the requested place of generation from the access control
object. A working software key does not fulfill a request to create a key
inside the Secure Enclave. In the [tested kernel](https://github.com/enoootina/iDroid/blob/6ebe6595c3a2c801c209354d18bcce6c160833f2/kernel/iokit.cpp#L2958-L2964),
AppleKeyStore connection type 0 selector 43 remains explicitly unsupported
in the experimental mode. No verified implementation of that operation for
the native DeviceIdentity path was available in this test environment.

The workflow failed its all-cases check with exit 1 after reporting all four
results. The host confirmed zero remaining guest processes. Firmware removal
passed. There was no account submission (`SIGNIN NOT_RUN`), and the test
cannot determine whether ADI provisioning would succeed if the key operation
worked. No APK or change to the phone branch was produced.

### Reproducing the check

The input kernel comes from [run 49429393545](https://github.com/enoootina/iDroid/actions/runs/49429393545).
The pinned kernel artifact was listed to expire on 2026-12-16 at 00:29 UTC.
A later rerun requires a fresh build of the same reviewed source, successful
ARM64 IOKit checks, and an updated artifact ID, run ID, size and digest pin
set in the diagnostic workflow. The new comparison uses Linux LLVM and
does not certify Xcode compatibility or replace the full guest suite.

## Settings compatibility checks on 2026-12-15

[The compatibility changes](https://github.com/enoootina/iDroid/commit/ea248ec9ef66567a636b245a3b8a33d16ada7f97)
cover three independent problems.

* File opens honor shared and exclusive advisory locks. Truncation waits
  until lock acquisition. A read-only open of a missing file can still
  legitimately return ENOENT.
* Firmware preparation retains the original on-demand provider for
  `com.apple.hsa-authentication-server` when the unique declaration belongs
  to the unique `com.apple.imagent` job. A [separate device test](https://github.com/tiann/iDroid/pull/1627#issuecomment-7687895023)
  motivated the change. It creates no endpoint and does not force startup.
* AppleKeyStore type 0 rejects malformed wrap inputs and explicitly reports
  unsupported selector 43 in normal mode too. The missing-method trace omits
  the request bodies for AppleKeyStore and AppleSEPManager.

[The kernel build](https://github.com/enoootina/iDroid/actions/runs/49443272128)
passed all three jobs, including native ARM64 checks, service migration
tests and the Linux file-lock test. Both guest runs used kernel SHA-256
`c9f8ab40e85c4dc229ce63dece46b666760e539db1b54561d2b38cf64d91f95e`.
The harness verifies the input artifacts, prepares a fresh iOS root and
runs the same four transient key cases as above.

The guest lock check uses a new disposable file. A nonblocking exclusive
open must leave its contents intact while two, then one, readers hold
shared locks. After both close, the open must succeed and truncate the
file. The service test requests a Mach port and releases it. A successful
lookup cannot establish a reply to a verification challenge. The panel
test recognizes screen labels locally, stops at the manual account form
and never enters credentials. It publishes no screenshots or raw guest logs.

### Experimental context enabled

[Run 49443872882](https://github.com/enoootina/iDroid/actions/runs/49443872882/job/152200047463)
used [the initial checks](https://github.com/enoootina/iDroid/commit/054dd651d49b6a8ef22aaef779e875b5af95b19a).
The guest reached the Home Screen gate in 104 seconds. One original HSA
provider was present and retained on demand. The `imagent` process was
present at the final sample. The port probe did not produce a conclusive
result. Process presence alone cannot demonstrate a successful lookup.

The panel recognized Wi-Fi, Settings, Apple Account options and the manual
form, in order. Both software P-256 cases passed. Both Secure Enclave
requests failed at creation with OSStatus `-26275`. Before the UI command,
the counters already included three `ADIProvisioningEnd -43004` lines.
While navigating Settings and during the following 14 seconds the counts
increased by three key-creation errors with code `-26275`, one ADI end
error and two `AKAnisetteError -8004` lines. These are matching log lines
across guest processes. They cannot establish a number of login attempts
or prove that one error caused the others.

The first guest lock check reported `stage=both code=0`. Its declaration
of Darwin `open` had incorrectly placed the flags in the variadic part of
the call. On Darwin ARM64 that passed them on the stack instead of in the
fixed second argument register w1. This invalidates the first lock result.
[The corrected test](https://github.com/enoootina/iDroid/commit/f6f4014b075a723e5ee4fdd8b8a7245879c1d03e)
fixes the prototype, distinguishes an unexpected descriptor from a missing
errno, imports the standard Mach functions directly, tracks port lookup
progress, and accepts either starting Settings screen.

The job exited with status 1. The host confirmed zero remaining guest
processes and removed the temporary firmware. It recorded `SIGNIN NOT_RUN`.

### First control boot with the experimental flag omitted

[Run 49445447630](https://github.com/enoootina/iDroid/actions/runs/49445447630/job/152205451167)
reached the Home Screen gate in 99 seconds. The guest lock test passed,
the original provider was retained and the Mach lookup succeeded. The
auxiliary checks were still pending after 18 seconds and completed before
the final sample. This explains why an early check can miss a result. It
does not establish what happened after the early check on the previous run.

Before the host released any synthetic key case or opened Settings, there
were already three matching `SecKeyCreateRandomKey -26276` lines, one
`ADIProvisioningEnd -43004` line and two `AKAnisetteError -8004` lines.
Both software cases passed. Both Secure Enclave requests failed at
creation with `-26276`. The selector trace is disabled in this mode.

Settings appeared before Wi-Fi during the quick action. The controller
expected the account options but the last recognized screen was Wi-Fi.
The panel remained connected and the Preferences process was present.
This is a UI test timeout. It cannot establish the behavior of the manual
form in this run. The job exited with status 1 and confirmed zero guest
processes left. Firmware removal succeeded. No account data was entered.

[The paired test revision](https://github.com/enoootina/iDroid/commit/ed83b1b2b00a84d34c9d8c463b54687e7948ea7a)
waits for the direct Settings screen to settle. It can return once from a
recognized Wi-Fi screen if that transition arrives after the first Account
tap. Host tests exercise direct entry, an unchanged frame, a transient
Settings screen and the delayed Wi-Fi transition. Each boot uses a fresh
guest and the same probe binary. A failure in one job cannot cancel the
other.

### Matched guest results

[Run 49446977250](https://github.com/enoootina/iDroid/actions/runs/49446977250)
finished both guest jobs. The only requested kernel option that differed
was `--experimental-acm-context`. Durations and service schedules can vary
across the two runners.

| Check | [Normal boot](https://github.com/enoootina/iDroid/actions/runs/49446977250/job/152210628533) | [Experimental context](https://github.com/enoootina/iDroid/actions/runs/49446977250/job/152210628532) |
| --- | --- | --- |
| Home Screen gate | 105 s | 99 s |
| Original HSA provider retained on demand | Yes | Yes |
| Mach bootstrap lookup returned a valid service port | Yes | Yes |
| Shared locks, conflicting open and deferred truncation | Passed | Passed |
| Software P-256, default and explicit access control | Both passed | Both passed |
| Secure Enclave, default and explicit access control | Both failed at creation, `-26276` | Both failed at creation, `-26275` |
| Wi-Fi, Settings, account options, manual form | All four recognized | All four recognized |
| Account submission | NOT_RUN | NOT_RUN |
| Guest processes left after shutdown | 0 | 0 |
| Firmware removal | Passed | Passed |

The following values count matching log lines. The first sample is at
the Home Screen gate before the four synthetic key cases. The second is
cumulative immediately before the Settings quick action. The final column
counts only new lines during navigation and the following 14 seconds.

| Mode and observation | Before probe release | Before Settings | During UI |
| --- | ---: | ---: | ---: |
| Normal, ACM context creation failed | 16 | 27 | 7 |
| Experimental, ACM context creation failed | 0 | 0 | 0 |
| Normal, key creation `-26276` | 3 | 6 | 3 |
| Experimental, key creation `-26275` | 3 | 7 | 3 |
| Normal, ADI end `-43004` | 0 | 2 | 1 |
| Experimental, ADI end `-43004` | 1 | 3 | 1 |
| Normal, Anisette `-8004` | 0 | 4 | 2 |
| Experimental, Anisette `-8004` | 2 | 6 | 2 |

In both jobs, reference-key failures appeared before the synthetic cases
and again during navigation. The experimental job recorded three unsupported
AppleKeyStore type 0 selector 43 calls while navigating. The normal boot
does not enable that trace. Both modes had ADI errors before the UI command.
The timing of the first such line varies, including across the two normal
boots. The counters alone cannot assign an operation to a particular caller.

These changes fixed the tested compatibility behaviors. Neither mode
produced the requested protected key or a verified sign-in. Both jobs
exited with status 1. The earlier native submission remains the last
observed account submission. The lack of a working reference-key operation
remains an implementation gap. The ADI failure still needs independent
explanation. The test does not establish that implementing a single
selector would resolve either account verification or ADI.

The phone branch was not modified and no APK was built. To reproduce this
comparison, the pinned kernel artifact `16834936982` is listed to expire
on 2026-12-22 at 02:02 UTC. The independent guest artifact `16782264889`
is listed to expire on 2027-03-14 at 16:42 UTC. For any expired input,
rebuild from reviewed source, verify the required jobs and update its
identity and digest pins before rerunning.

## Registration on first boot and restart, 2026-12-15

### Scope and controls

[Kernel revision 211d595](https://github.com/enoootina/iDroid/commit/211d59584085e634e09748548245f37e9c927889)
adds an opt-in storage trace for `adid`. It counts ordinary file operations
and fileport calls across threads in that role. The new trace reports
operation categories and Darwin errors. It excludes read and write calls on
standard descriptors and emits no paths, contents or descriptor numbers.
On an open that returns ENOENT, it also checks whether the resolved parent
was a directory. This is a separate observation after the failed call.
A concurrent change is possible. The parent observation does not add a
second failure to the open count.

[The kernel build](https://github.com/enoootina/iDroid/actions/runs/49450278847)
passed its build, firmware preparation and native ARM64 IOKit jobs.
The pinned kernel SHA-256 is
`fa79bdf9cbafb424f9f802445ebc76c193a9dff28cdd85a2185baf9214428c82`.
The Actions kernel artifact `16837856570` was listed to expire on
2026-12-22 at 02:52 UTC.

[The new harness](https://github.com/enoootina/iDroid/commit/972bede63ec8494d42ad78e6dea290b8042007af)
omits the synthetic key, lock and service probes. It checks for a leftover
guest probe, job and signals. Each mode starts from a separate disposable
installation. Within a mode the runner opens Settings at first boot, stops
the guest processes and starts the same root again. The forced restart
skips the normal iOS shutdown sequence. The Data directory must keep the same
device and inode. Each boot has its own kernel copy, shared memory, panel
connection, readiness signal, quick action FIFO and counters. The runner
checks that the guest processes and reader threads have stopped before
starting again. No user account information is entered.

The first sample precedes the Settings command. The UI interval includes
navigation and 18 additional seconds. The collector counts only fixed
markers. It pairs an explicit successful ADI start with a subsequent
`ADIProvisioningEnd -43004` in the same log stream. A new start cancels the
earlier interval. The pairing is by order, with no request identifier, so
concurrent activity can appear in the same interval. A successful HTTP
start cannot establish an HTTP result for completion. An ADI error before
opening Settings cannot establish a password failure.

The earlier log from [run 49429815919](https://github.com/enoootina/iDroid/actions/runs/49429815919)
serves as a parser check. Its fourth capture contained one HTTP 200 on
start, one explicit successful start and one matching failed end. All seven
catalogued `akd` lookups for `adid` returned a descriptor. In all seven,
`error_known=0` means the status field could not be decoded. A printed zero
there is not proof of an error-free reply from the service.

### Results with only the job refresh on restart

[Run 49450822520](https://github.com/enoootina/iDroid/actions/runs/49450822520)
completed the first boot and navigation to the empty manual form in both
modes. The normal job reached its readiness gate at 112 seconds and the
experimental job at 110 seconds. Each job recorded three failed ADI ends
before the Settings quick action and one more during navigation. There
was no key probe job, external credential input or account submission.

| Observation | [Normal, first boot](https://github.com/enoootina/iDroid/actions/runs/49450822520/job/152223536865) | [Experimental, first boot](https://github.com/enoootina/iDroid/actions/runs/49450822520/job/152223537293) | Experimental restart |
| --- | ---: | ---: | ---: |
| HTTP 200 on start / explicit start success | 4 / 4 | 4 / 4 | 2 / 2 |
| Failed end with `-43004` / matched interval | 4 / 4 | 4 / 4 | 2 / 2 |
| Anisette `-8004` lines | 8 | 8 | 4 |
| Key creation `-26276` / `-26275` lines | 10 / 0 | 0 / 10 | 0 / 4 |
| Read-only open missing during matched intervals | 4 | 4 | 2 |
| Parent directory present during matched intervals | 4 | 4 | 2 |
| Missing stat result during matched intervals | 4 | 4 | 2 |
| FairPlayIOKit queries returning zero services during matched intervals | 8 | 8 | 4 |
| Lookup replies carrying a descriptor, status unknown | 28 | 28 | 14 |
| URL error lines, all before Settings | 3 | 3 | 0 |

Across all three complete samples the `adid` trace showed no open with
create or write intent, non-stdio write, directory creation, fileport
operation or permission denial. None of the storage counters reached the
per-window cap. The parent-directory observation was positive for every
missing open. This contradicts a failed file creation or a missing parent
as a necessary event in these windows. It does not show whether an earlier
state file should already exist, or whether another process could store it.
The count of zero-service queries alone cannot establish cause.

The normal restart had active `akd` and `adid` but the Home Screen marker
did not appear within 330 seconds. That job exited with status 2. Its
restart produced no complete registration counters and is excluded from
the table. The other restart reached the gate after 279 seconds. Its panel
had only one frame and Preferences was not observed on timeout. Both ADI
failures on that restart preceded the UI command. Its job exited with
status 1. Both jobs completed process cleanup after each boot.

### Follow-up on the restart

[The follow-up harness](https://github.com/enoootina/iDroid/commit/2b729199158ac62447764bdb604c6e72a91066aa)
uses the existing Data preparation step from the computer boot scripts
before restarting. The existing disk must be nonempty and keep its device,
inode and size. This step refreshes startup preferences in the disposable
root. It does not promise that file contents are identical across boots.
The second panel port no longer reuses the first audio port. The harness
tracks frame counts, connection state and system process presence. It now
reports partial counters if the Home Screen wait expires.

After 120 seconds on one connection the phone panel can normally appear
without a Home Screen notification. In the harness, live system services
and more than one frame are also required for this fallback. Only a fresh
frame after the Settings command and a recognized form count as navigation.
The fallback cannot produce a positive registration verdict. The two
harnesses differ in multiple ways. A change in the second boot cannot
by itself establish which change mattered.

### Results after preparing the same disk again

[Run 49453250527](https://github.com/enoootina/iDroid/actions/runs/49453250527)
used the same kernel and guest artifacts. The initial navigation reached
the manual account form on both machines. Both restarts confirmed the same
disk and Data directory. Both reached the 400-second readiness timeout.
The panel was connected and on, but only one frame had been received at
each 45-second sample up to 360 seconds. SpringBoard, backboardd, notifyd
and idroid-installd each had a single observed process across those samples.
Process polling can miss restarts between samples. These counters do not
prove that the user interface was responsive.

The two jobs exited with status 2 because the second readiness condition
was not met. The following restart columns count events **up to timeout**.
No Settings command was sent in either of those columns. Guest cleanup
reported zero remaining processes after all four boots. All four jobs
across both runs removed their temporary firmware successfully.

| Observation | [Normal first](https://github.com/enoootina/iDroid/actions/runs/49453250527/job/152231730143) | Normal restart | [Experimental first](https://github.com/enoootina/iDroid/actions/runs/49453250527/job/152231730640) | Experimental restart |
| --- | ---: | ---: | ---: | ---: |
| HTTP 200 on start / other HTTP code | 3 / 1 | 3 / 0 | 3 / 1 | 2 / 0 |
| Explicit successful ADI starts | 3 | 3 | 3 | 2 |
| Matched failures with `-43004` | 3 | 2 | 3 | 2 |
| Explicit successful ADI ends | 0 | 0 | 0 | 0 |
| URL error lines across the whole sample | 3 | 0 | 3 | 0 |
| URL error lines inside matched intervals | 0 | 0 | 0 | 0 |
| Key creation `-26276` inside matched intervals | 3 | 2 | 0 | 0 |
| Key creation `-26275` inside matched intervals | 0 | 0 | 3 | 2 |
| Reference-key failure lines inside matched intervals | 6 | 4 | 6 | 4 |
| Missing read-only opens inside matched intervals | 3 | 2 | 3 | 2 |
| Existing parent directories inside matched intervals | 3 | 2 | 3 | 2 |
| Zero-service FairPlayIOKit results inside matched intervals | 6 | 4 | 6 | 4 |

There was one successful start on the normal restart without a matching
end in the observation window. Its outcome is unknown. The two first
boots each also recorded one start response other than HTTP 200 and
three URL errors outside the matched intervals. The bounded classifier
did not identify the individual codes. No general claim about the network
or the HTTP result of the completion request follows from these counts.

### What these runs establish

* Seven usable samples from eight boots contained 21 explicit successful
  starts, 20 matched failed ends and no confirmed successful end. These
  are background service events. All four initial boots
  reached the empty manual form. None of the four restart tests verified
  a second form. One restart produced no registration sample.
* The failure reproduced without the synthetic guest checks, before
  entering Settings and with a reused data volume. A fresh installation,
  test key generation and a submitted password are not necessary for
  reproducing this failure.
* Across the 20 matched intervals there were 20 missing read-only opens,
  20 observations of an existing parent and 40 queries with no matching
  FairPlayIOKit service. No attempt by the traced service to open a file
  for creation or writing, non-stdio write, fileport call, storage denial
  or trace-cap event was observed. Counts do not establish file identity
  or the distribution across individual intervals.
* Only the follow-up measured key and URL errors inside matched intervals.
  Across its ten intervals there were ten key-generation errors, twenty
  reference-key failure lines and no recognized URL error. This reinforces
  the remaining key-operation issue but does not establish a causal link
  to `-43004` or distinguish it from the missing IOKit dependency.
* The repeat-boot screen stall is reproducible in these disposable Linux
  runs. Refreshing Data did not fix it. The startup notification, CPU
  display path and the result of stopping the guest forcibly remain
  separate investigation targets. No conclusion about a physical Android
  device follows from the one-frame observation.

All runs recorded `SIGNIN NOT_RUN`. No protected key provider, device
identity, verification response, or account state was substituted. There
was no APK build or change to the phone branch.

## Restart and Settings service comparison, 2026-12-15

### Why this comparison was needed

The previous tests counted individual error lines across all failed
registrations. Ten key creation error lines across ten intervals could also
mean two errors in one interval and none in another. The
[revised test](https://github.com/enoootina/iDroid/commit/cf6289c57f1a5104b6307d32bd146477170057bc)
counts intervals with zero, one or multiple key errors. It records the
relative order of the first matching key error and zero-service result.
When two lines both carry recognizable process headers, it also compares
their numeric process identifiers in memory. An absent or contradictory
header gives an unknown result. Output consists of fixed counts. The
ordering is the reader's merged log order. It cannot identify a request
across a process boundary or establish causality.

The registration check now requires an explicit successful end paired
with each successful start. It rejects a stray success marker, an
unmatched start, a recognized error or a truncated trace. The form must
be recognized in a new frame while Preferences is present. Neither a
successful registration nor a form conveys a signed-in account.

The panel normally omits duplicate pictures. A single initial frame
on its own is insufficient evidence of stopped composition. A separate
read-only connection can compare the current sequence and pixels to the
primary client's frame. It has a five-second deadline, sends no commands
and never supplies frames to the UI test. The kernel reports periodic
swap totals only when swaps continue, so these counts are lower bounds.
The launcher also checks the guest's own Home Screen file before teardown,
afterward and after refreshing Data, before the next boot removes the old
marker. This check covers that particular file only.

On a static restart with live services, the test samples the second link
after 120 seconds of continuous connection. At 180 seconds it may request
Wi-Fi Settings once without declaring readiness. The test only taps
recognized Settings controls and it never submits credentials. A request
without a fresh recognized form counts as unsuccessful. This changes the
time and action budget from the earlier 400-second passive timeout.

### Phone observations and scope of the change

Five earlier phone captures from December 14 contained six Settings
lookup replies for the policy service and 110 for the Spotlight knowledge
service. All were classified as pruned and carried zero descriptors.
Another six replies to the App Store concerned Screen Time. The table
counts log records. It does not measure unique user actions or provide
decoded service status.

| Capture suffix | Settings policy | Settings search | App Store Screen Time |
| --- | ---: | ---: | ---: |
| 134911 | 1 | 12 | 1 |
| 142805 | 1 | 2 | 3 |
| 145646 | 2 | 16 | 1 |
| 184639 | 1 | 16 | 0 |
| 204824 | 1 | 64 | 1 |

In the same captures there were 428 recorded replies to `akd` for the
configured `adid` service with one descriptor and unknown status. Thus
the evidence for a pruned Settings service does not also identify a
missing launchd entry for ADI. The newer Settings reader reproduced the
six policy and 110 search counts from the original five phone captures.

[Revision f599e93](https://github.com/enoootina/iDroid/commit/f599e938d4327530ccba6b012eaf3f3e08fc027d)
keeps the original jobs for `com.apple.dmd.policy`,
`com.apple.ScreenTimeAgent.private` and `com.apple.spotlightknowledged`
on demand only when the expected owner and declaration are unique.
Screen Time additionally requires a verified policy provider. See
[the upstream widget report](https://github.com/tiann/iDroid/pull/2025)
and [the follow-up on repeated connections](https://github.com/tiann/iDroid/pull/2088).
The search updater and the watch configuration retain their previous
policy. The change leaves the firmware executables and their access
controls intact.

[Build 49489464200](https://github.com/enoootina/iDroid/actions/runs/49489464200)
passed the firmware tool tests, kernel build and native IOKit checks.
The migration test includes reapplying preparation, missing or ambiguous
owners, an inactive declaration and the watch configuration.
[The comparison](https://github.com/enoootina/iDroid/commit/bdc0d4bb6b6c7165f591019cc627350e66fd7c60)
uses two reviewed source trees and independently pinned artifacts. The
kernel binary in both has SHA-256
`fa79bdf9cbafb424f9f802445ebc76c193a9dff28cdd85a2185baf9214428c82`.
The original version uses artifact `16837856570` and the new version
uses `16855031925`, listed to expire on December 22 at 07:36 UTC.
The two firmware preparations run on different machines. Their timing
can vary. Both use the normal kernel settings and immediate guest stop.

### Comparison of the two forced stops

[Run 49488735514](https://github.com/enoootina/iDroid/actions/runs/49488735514)
used the earlier service configuration and 56 host checks in both jobs.
The TERM-first job gave the guest processes up to two seconds to close
before escalation. The immediate job went directly to the stop signal used
by the Android launcher for guest processes. Both strategies targeted only
the isolated copies of the test kernel on disposable hosts. Neither
performs an orderly iOS shutdown.

| Observation | [TERM first](https://github.com/enoootina/iDroid/actions/runs/49488735514/job/152349822716) | TERM restart | [Immediate first](https://github.com/enoootina/iDroid/actions/runs/49488735514/job/152349823121) | Immediate restart |
| --- | ---: | ---: | ---: | ---: |
| Time of Settings request, seconds since launch | 127 | 183 | 99 | 182 |
| Home marker at request | Yes | No | Yes | No |
| Primary frames at request | 49 | 1 | 47 | 1 |
| Manual form confirmed | Yes | No | Yes | No |
| Explicit successful starts | 3 | 4 | 3 | 3 |
| Matched failures with `-43004` | 3 | 4 | 3 | 3 |
| Failed ends before / after the request | 2 / 1 | 2 / 2 | 2 / 1 | 1 / 2 |
| Explicit successful ends | 0 | 0 | 0 | 0 |
| Intervals with exactly one key error | 3 | 4 | 3 | 3 |
| First key error before first zero-service result | 3 | 4 | 3 | 3 |
| Intervals with a missing read-only open | 3 | 4 | 3 | 3 |
| Reference-key error lines inside the intervals | 6 | 8 | 6 | 6 |
| Zero-service results inside the intervals | 6 | 8 | 6 | 6 |
| Recognized URL error lines inside the intervals | 0 | 0 | 0 | 0 |

All thirteen matched failures each contained a single recognized
`SecKeyCreateRandomKey -26276` line followed by at least one zero-service
FairPlayIOKit result. No pair had enough header information to associate
the key line with the end by PID. No successful interval was available
for comparison. The ordering is consistent with the key error appearing
earlier in this logging path. The observations cannot prove that the key
error causes the subsequent events.

Each first boot produced a guest marker that survived both teardown and
preparation. On each restart the independent connection received the same
pixels and a changed sequence number, with power on and the original
connection still open. A sequence change alone can also be generated by
a settle notification. Each primary connection delivered just one picture,
including after W. Preferences was absent at the final timeout sample.
SpringBoard CPU ticks increased between samples, which establishes some
execution without proving responsiveness. The periodic swap summary stayed
at zero even on successful first-boot navigation. It cannot distinguish
a static display from a functioning one in these runs. In
[`swap_end`](https://github.com/enoootina/iDroid/blob/211d59584085e634e09748548245f37e9c927889/kernel/iokit.cpp#L1462-L1486)
a direct presentation with no GPU waits or signals can skip the swap
thread that emits this summary.

Both jobs exited with code 1 after the registration check. Neither the
observed termination policy nor the marker retention check restored
second-boot navigation. Each boot reported zero guest processes left.
Both jobs removed their temporary firmware.

### Comparison with the first provider revision

[Run 49489850026](https://github.com/enoootina/iDroid/actions/runs/49489850026)
passed 58 host tests per job. The configuration check compares the actual
job with the original after removing only the three eager launch keys. It
also verifies the owner's disabled override and rejects duplicate owners.
The Settings reply counters report only the three selected endpoints.

| Observation | [Control first](https://github.com/enoootina/iDroid/actions/runs/49489850026/job/152357670487) | Control restart | [Restored first](https://github.com/enoootina/iDroid/actions/runs/49489850026/job/152357670971) | Restored restart |
| --- | ---: | ---: | ---: | ---: |
| Policy / Screen Time original jobs verified on demand | 0 / 0 | 0 / 0 | 1 / 1 | 1 / 1 |
| Settings policy replies with descriptor / total | 0 / 1 | 0 / 0 | 1 / 1 | 0 / 0 |
| Settings search replies marked pruned | 16 | 0 | 16 | 0 |
| Manual form confirmed | Yes | No | Yes | No |
| Successful starts | 3 | 2 | 4 | 2 |
| Matched failures with `-43004` | 3 | 1 | 4 | 2 |
| Explicit successful ends | 0 | 0 | 0 | 0 |
| Exactly one key error before the first zero-service result | 3 | 1 | 4 | 2 |
| Failed ends before / after the request | 2 / 1 | 0 / 1 | 3 / 1 | 0 / 2 |
| Recognized URL errors within matched intervals | 0 | 0 | 0 | 0 |

The policy lookup changed from pruned and no descriptor to configured
and one descriptor. The reply status remained unknown. Neither first
boot recorded a Settings lookup for the Screen Time endpoint. Its job
configuration was verified independently. The control restart contained
one successful start with no observed conclusion. None of the ten failed
intervals provided usable PID attribution. Both restarts retained the
guest marker through preparation and produced unchanged pixels on a new
connection. Neither reopened Settings. All boot cleanups and both temporary
firmware removals completed. Both jobs exited with code 1.

The first version assumed the search endpoint was uniquely declared by a
job with the same label. The original guest catalog did not satisfy that
check in either job. The provider check therefore also failed on both
profiles. The independent ADI end errors remain visible in the counters.
The two verified provider changes are insufficient for registration on
these guests.

### Search ownership and first-screen control

[Revision 6884e76](https://github.com/enoootina/iDroid/commit/6884e765e7312c639a7017e650c01f0d20a404f8)
checks for a single declaration of the exact search endpoint within
the four previously pruned search jobs. A duplicate declaration, a
duplicate job label, a disabled declaration or a service declared by an
unrelated job cannot qualify. The updater can only qualify if it is itself
the verified owner. No service is reassigned.
[Build 49493539619](https://github.com/enoootina/iDroid/actions/runs/49493539619)
passed the new ownership test, the migration tests, the other firmware
checks and the kernel and ARM64 IOKit jobs. Artifact `16856651437`
has the same kernel binary digest as above and was listed to expire on
December 22 at 08:03 UTC.

[The follow-up test](https://github.com/enoootina/iDroid/commit/0d6834b2ab18e7890529592e8505993e3cbe2234)
compares visiting Settings on boot one with leaving the first boot at
Home for 45 seconds. The latter records background service activity with
no Settings request. Its first-boot condition tests preparation only,
and the form check is explicitly skipped. Both restarts still require
fresh Settings frames, the manual form and successful ADI completion.

[Run 49493891832](https://github.com/enoootina/iDroid/actions/runs/49493891832)
passed 59 host checks per job. On all four boots the original firmware
had one declaration of `com.apple.spotlightknowledged`. Its owner was
`com.apple.spotlightknowledged.updater`. The current cache retained the
actual declaring job on demand along with the original policy and Screen
Time jobs. All twelve ownership and configuration checks passed.

| Observation | [Settings first](https://github.com/enoootina/iDroid/actions/runs/49493891832/job/152366965523) | Settings restart | [Home first](https://github.com/enoootina/iDroid/actions/runs/49493891832/job/152366965972) | Home restart |
| --- | ---: | ---: | ---: | ---: |
| Policy replies with descriptor / total | 1 / 1 | 0 / 0 | 0 / 0 | 0 / 0 |
| Search replies with descriptor / total | 8 / 8 | 0 / 0 | 0 / 0 | 0 / 0 |
| Manual form confirmed | Yes | No | Skipped | No |
| Successful starts | 3 | 2 | 2 | 2 |
| Matched failures with `-43004` | 3 | 2 | 2 | 2 |
| Explicit successful ends | 0 | 0 | 0 | 0 |
| Exactly one key error before the first zero-service result | 3 | 2 | 2 | 2 |
| Recognized URL errors within matched intervals | 0 | 0 | 0 | 0 |

All eight search replies were for a configured endpoint and contained
one or more descriptors. The previous trial had sixteen replies for the
pruned endpoint and none with a descriptor. The different numbers of
requests cannot establish a performance improvement. The status field of
the new replies could not be decoded. There were no Settings replies for
Screen Time in this trial. Only its on-disk configuration was verified.

The Home control recorded two failed ends without opening Settings and
its subsequent boot still did not reach the form. Both restarts had one
primary frame, identical pixels on the second connection, different
sequence numbers and no Preferences process at the final sample.
Neither the earlier visit to Settings nor the missing search endpoint
is required for the observed restart failure. Both jobs exited with
code 1, all four boots left zero guest processes and both firmware
removal steps passed.

### Combined outcome of the three new runs

* The three comparisons cover twelve Linux ARM64 boots on six
  disposable installations. Five out of five planned first-boot form
  checks passed. The other first boot was the Home control. No restart
  reached the form in six attempts. These runs do not establish the
  restart behavior of a physical phone.
* All 33 explicit successful starts were counted. There were 32 matched
  ends with `-43004`, no explicit successful end and one unknown outcome.
  Each matched interval contained one `-26276` key error before the first
  zero-service FairPlayIOKit observation. All 32 also contained a missing
  read-only open. Across those intervals there were 64 reference-key
  failure lines, 64 zero-service results and no recognized URL error.
  Eighteen recognized URL error lines occurred elsewhere. These counts
  do not exclude an unrecognized network error.
* Of 83 key-creation errors in the full samples, 51 fell outside the
  matched intervals. No matched interval had enough PID information to
  pair a key line and its failed end by process. The log sequence alone
  cannot establish a single cause or distinguish concurrent operations.
* All twelve snapshots were checked against their pre-action and
  subsequent deltas. Guest credentials were never entered. The changed
  launchd lookup results do not demonstrate an authenticated session.
  The phone branch and APK were left unchanged.

## Settings registration writers and activation policy, 2026-12-15

### Which process reports each failure

The [kernel build](https://github.com/enoootina/iDroid/actions/runs/49498718994)
and [comparison harness](https://github.com/enoootina/iDroid/commit/9afecdd5ca4747530d3c891f88e0fce1473492b7)
add an opt-in stream of fixed event types for four system roles. The collector
uses the writer's guest process ID and host thread ID internally, then publishes
aggregate counts. It keeps existing text counters separately as a coverage
check. A forwarded message can describe work done elsewhere. The writer is the
process issuing the system call.

[Run 49499219317](https://github.com/enoootina/iDroid/actions/runs/49499219317)
used two fresh data volumes and the same Linux ARM64 kernel. Neither job
submitted an account, enabled the ACM experiment or launched an extra key
probe. The form check used local screen recognition. The idle control
completed its observation without requesting Settings. Its workflow status
only describes the control, with the registration gate marked `NOT_RUN`.

| Observation | [Settings](https://github.com/enoootina/iDroid/actions/runs/49499219317/job/152385096302) | [Idle](https://github.com/enoootina/iDroid/actions/runs/49499219317/job/152385096806) |
| --- | ---: | ---: |
| Home ready, seconds | 99 | 137 |
| Time after readiness, seconds | 96.01 | 90.03 |
| Manual sign-in form | Reached | Not requested |
| Paired failures before readiness | 2 | 3 |
| Paired failures after readiness | 1 | 0 |
| Explicit successful ends | 0 | 0 |
| Start HTTP 200 / other | 3 / 1 | 3 / 0 |
| Start and failed end written by akd | 3 | 3 |
| Key error in the same process as the failed end | 3 | 3 |
| Key error in the same thread as the failed end | 1 | 1 |
| Key errors outside the matched intervals | 6 | 4 |
| Direct FairPlayIOKit queries returning zero, from adid | 6 | 6 |
| Zero results from notification subscriptions | 0 | 0 |
| adid service lookup replies with a descriptor | 24 / 24 | 21 / 21 |
| Recognized URL error lines within the intervals | 0 | 0 |

All six matched starts and failed ends were written by `akd`. Each interval
included a key-creation error `-26276` written by that same process, then a
missing read by `adid` and an empty direct service match by `adid`.
The failure code was `-43004` throughout. The temporal order cannot establish
that one error caused the other. The file observation does not identify a
specific file, and a descriptor does not guarantee a successful service reply.
No per-reply status was decoded for these 45 bootstrap replies.

The source of the text markers was the existing writev preview. Both samples
had zero skipped records, ambiguous intervals, writer rate caps, phase
crossings or unmatched ends. All 255 totals in each sample equalled the
pre-action count plus the later increment. Both guests shut down with no
remaining process and both firmware removal steps succeeded. The Settings
window exceeded the target by six seconds to preserve the minimum post-form
wait. The presence of the same error at idle is meaningful, but comparing
rates across these samples would give an unreliable result.

### Controlled change to the startup rules

The [next kernel and firmware preparation build](https://github.com/enoootina/iDroid/actions/runs/49500012163)
retains the default profile and offers a reversible job activation test on a
disposable phone root. Only the original job owners of three known endpoints
qualify. The variant applies the existing on-demand policy to `akd`,
`appleaccountd` and `appleidsetupd`. It keeps each executable and its
MachServices intact. A separate cache stamp prevents one policy from being
reused for the other. The firmware tests exercise original → demand → demand
→ original and reject missing, duplicate, inactive and misplaced owners, as
well as Watch and Mac roots. Validation runs before any write to the disabled
job overrides.

The [second harness](https://github.com/enoootina/iDroid/commit/5e23d5396f084f815536fab9aac2992bb017d0ee)
compares the entire resulting job cache with the expected change, checks the
preserved source and disabled overrides, and gives both samples a 135-second
target after readiness. The writer check distinguishes direct service matches
from notifications and excludes recognized truncated records. It compares
the sending and receiving processes for successful Mach enqueues on either
side of a service lookup. These observations contain no transaction ID or
reply payload. Enqueue traces alone cannot prove that a reply belongs to a
particular request.

[Run 49500849878](https://github.com/enoootina/iDroid/actions/runs/49500849878)
verified that the only relevant start field present in all three original
jobs was `LaunchEvents`. The two installed caches passed the intended
comparison. Both boots used normal security settings.

| Observation | [Original jobs](https://github.com/enoootina/iDroid/actions/runs/49500849878/job/152391451651) | [On demand](https://github.com/enoootina/iDroid/actions/runs/49500849878/job/152391451231) |
| --- | ---: | ---: |
| Home ready, seconds | 111 | 113 |
| Time after readiness, seconds | 135.01 | 135.00 |
| Manual sign-in form | Reached | Reached |
| akd / appleaccountd / appleidsetupd start records | 1 / 1 / 1 | 1 / 1 / 0 |
| HTTP 503 at boot / during navigation and wait | 1 / 0 | 1 / 0 |
| HTTP 200 at boot / during navigation and wait | 2 / 1 | 2 / 1 |
| End failures from akd at boot / during navigation and wait | 2 / 1 | 2 / 1 |
| Explicit successful ends | 0 | 0 |
| Key errors reported by akd | 9 | 9 |
| Empty direct service matches from adid | 6 | 6 |
| akd → adid / adid → akd peer records | 25 / 24 | 27 / 24 |
| Bootstrap replies with a descriptor | 24 / 24 | 24 / 24 |
| Truncated marker previews | 18 | 18 |

The change affected observed process startup. It did not prevent the three
failed registrations per sample. No new HTTP 503 was recorded after the
Home boundary, where each sample still recorded an HTTP 200 for a start
and a failed end. The results do not establish which server or intermediary
produced a 503. They do not justify promoting the startup change to the phone
build.

All 330 totals per sample reconcile. Both shutdown and firmware cleanup
checks passed. The text counter found three intervals per sample. The
stricter writer parser discarded all six intervals because the preview
limit was reached on related messages. Its zero strict pairs do not imply
a lack of reported failures. The individual start and end records remain
observable. These samples cannot be used to claim a per-attempt IPC chain.

### Time between Home readiness and opening Settings

The [revised diagnostic](https://github.com/enoootina/iDroid/actions/runs/49502868280)
counts a fully delimited reference-key failure phrase in a truncated
description as auxiliary evidence. It blocks a positive verdict. Any
truncated tail with an ADI provisioning, key-generation API or Anisette
marker invalidates the interval even if the visible digits look complete.
The [timing harness](https://github.com/enoootina/iDroid/commit/b847b1b0069ccf5227d7cc4fd953d1517ab4abf5)
separates the initial boot, an optional Home wait, and Settings navigation.
It records whether the next recognized start response immediately after
a 503 is a 200, without inferring an HTTP request identifier.

[Run 49503116638](https://github.com/enoootina/iDroid/actions/runs/49503116638)
used the original account job profile in both cases. Both new installations
reached the manual form. Both guest shutdowns and firmware cleanups passed.

| Observation | [Immediate](https://github.com/enoootina/iDroid/actions/runs/49503116638/job/152398330540) | [Wait 90 seconds](https://github.com/enoootina/iDroid/actions/runs/49503116638/job/152398331046) |
| --- | ---: | ---: |
| Home ready, seconds | 109 | 106 |
| Time from navigation start to observation end, seconds | 135.00 | 135.00 |
| Failed pairs at Home readiness | 3 | 3 |
| New failed pairs during extra Home wait | No wait | 0 |
| New failed pairs during Settings and observation | 1 | 1 |
| Start responses HTTP 200 / other | 4 / 0 | 4 / 0 |
| Ends with -43004 / explicit successful ends | 4 / 0 | 4 / 0 |
| Key error before first empty direct service match | 4 / 4 | 4 / 4 |
| First reference phrase after key error and before direct match | 4 / 4 | 4 / 4 |
| First missing read before direct match | 4 / 4 | 4 / 4 |
| Key writer and end writer in same process / same thread | 4 / 1 | 4 / 0 |
| akd → same adid PID between key error and first direct match | 4 / 4 | 4 / 4 |
| Same adid PID → akd after first direct match and before end | 4 / 4 | 3 / 4 |
| Bootstrap replies with a descriptor | 28 / 28 | 28 / 28 |

Both samples had 20 complete reference error phrases in truncated descriptions.
There were zero uncertain marker records, unmatched ends, overlaps, phase
crossings, skipped records or reported writer and peer caps. For each of the
332 fields, Home plus the idle increment matched the pre-action count, and
that count plus the UI increment matched the final value.

The initial errors recurred without any observed 503. Waiting at Home did
not prevent an additional failed registration during the Settings window.
The matching process observations show active communication, with both
directions in seven of the eight failure windows. The trace is emitted after
enqueue, so the absence of one direction within a window does not establish
a lost message. The two processes can exchange unrelated messages. The test
did not inspect IPC payloads or infer a transaction ID.

### Combined interpretation of these six installations

Five planned manual forms opened and one control stayed at Home. Across
the three comparisons there were 20 successful starts, 20 explicit
`-43004` ends reported by `akd`, and zero explicit successful ends.
The writer and phase checks retained 14 failure intervals. The six remaining
ends came from the activation comparison with incomplete previews.
All 149 bootstrap replies observed for `akd` looking up `adid` carried at
least one descriptor. The traces also contained 40 direct zero-result
FairPlayIOKit matches issued by `adid` and 54 key-creation errors reported
by `akd`. Only 20 key error records occurred inside start/end windows.
Counting every key error as a separate sign-in attempt would overstate
the failures.

The evidence supports two unresolved compatibility issues. The earlier
isolated test failed to create the requested protected key, and the
registration service repeatedly found no matching IOKit provider. Apple
[documents the hardware requirement for the requested Secure Enclave key](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave).
These observations do not establish which requirement was decisive for
each failed end. No test submitted a password, challenged a second factor,
or confirmed an authenticated session. The diagnostic flags remain opt-in,
and the phone build was left unchanged.

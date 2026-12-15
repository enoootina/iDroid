# Safari on iDroid with the software compositor

On 15 December 2026 two clean iPhone guests displayed the iCloud
landing page and opened an Apple Account prompt after one tap on
**Sign In**. Both guests ran on Linux ARM64. The test stops at the
prompt. A successful check means the page is visible. The test does
not enter account data or establish a signed-in session.

## What changed

In the [earlier comparison](https://github.com/enoootina/iDroid/actions/runs/49510393003)
Safari ran the local page's JavaScript and handled a tap while the
center of the display stayed white. The address bar alone could give
a misleading impression that the page was visible.

The [upstream firmware tool](https://github.com/tiann/iDroid/blob/603b0625b175e6ad2b0927c94fb1706374880147/tools/fwprep/cache.go#L133-L140)
describes the wide-color tiles that the software compositor left
blank. This workflow pairs that revision of the kernel with the same
revision of the firmware tool, refreshes the cache with `fwprep job`,
and requires the upstream WebCore entry in `idroid-cpu` before boot.
The earlier and later versions also differ in other areas, so this
comparison cannot isolate any one upstream change.

## Results on upstream 603b0625

All runs used fresh iOS 27.2.1 (24B156) roots. The second layout
added the AppOS image from the same IPSW with a checked size and
SHA-256 using the upstream extractor. Times below are elapsed
seconds since each navigation request, including the recognition
interval. They describe these runners only.

| Run | Layout | Local paint, JS, timer and tap | iCloud landing button | iCloud account prompt | Direct Apple Account prompt |
| --- | --- | --- | --- | --- | --- |
| [First check](https://github.com/enoootina/iDroid/actions/runs/49516747619/job/152445642859) | Stock | Passed | Seen, no tap | Unverified | 8 s |
| [First check](https://github.com/enoootina/iDroid/actions/runs/49516747619/job/152445642854) | With AppOS | Passed | Seen, no tap | Unverified | 10 s |
| [Second check](https://github.com/enoootina/iDroid/actions/runs/49518513231/job/152451771867) | Stock | Passed | Tapped at 11 s | 40 s | Skipped |
| [Second check](https://github.com/enoootina/iDroid/actions/runs/49518513231/job/152451771752) | With AppOS | Passed | Tapped at 22 s | 47 s | Skipped |

The first test compared every pixel of the page before allowing a tap.
Changes elsewhere on the page invalidated every candidate. The second
test still required the same display connection and a pixel match in
the area surrounding the recognized button. Both layouts then reached
the next screen. These results show the stock installation was
sufficient to display the iCloud prompt in this test.

## Fixed public beta

The [upstream build](https://github.com/tiann/iDroid/actions/runs/49516380398)
provides `iDroid-46e3bc2.apk`, version 0.8-173-g46e3bc2. The beta
release URL moves as upstream publishes builds. These hashes identify
the particular file and kernel used for the follow-up.

| Object | SHA-256 |
| --- | --- |
| Original APK | `d982bcd78b5b423dcd79671dc95a3c67fddd7421f9ac90c3d5f7259ade8c645b` |
| Packaged ARM64 kernel | `f9437e8a98f11265aff42a683a9cd05890f2b82f3a244f2e604e38f62f28cdb2` |

The [kernel job](https://github.com/enoootina/iDroid/actions/runs/49519797807/job/152456961215)
downloaded the upstream artifact, verified the APK hash and extracted
the exact kernel. The local rebuild step was skipped. The ARM64 runner
uses host `fwprep` from the same source revision, guest DNS and an
instrumented installer with three fixed browser destinations. Those
commands exist only in the disposable test guest. The public APK is
unchanged.

The [first beta check](https://github.com/enoootina/iDroid/actions/runs/49519797807/job/152457274316)
required the exact email-or-phone prompt text alongside Apple Account or
iCloud content. It rechecked that the prompt was still visible two
seconds later. Each site was preceded by a fresh interactive loopback
control. Safari displayed the iCloud prompt at 51 seconds and the
direct Apple Account prompt at 11 seconds. The Settings check then
timed out while waiting to identify the first screen through the
Wi-Fi shortcut. The Settings process was present. Its screen could
not be classified, so that run correctly failed overall.

The follow-up opens Settings directly from Home before opening Safari.
It checks each recognized navigation target on the current panel before
tapping and stops at the manual form. It can repeat recognition with a
second page segmentation mode. It never uses a guessed account position.
Local checks include 30 tests covering OCR, frame freshness, transitions,
the panel protocol and report verdicts.

The [final stock run](https://github.com/enoootina/iDroid/actions/runs/49522115322/job/152464285943)
passed all three visibility checks on a single boot. The
[kernel step](https://github.com/enoootina/iDroid/actions/runs/49522115322/job/152464059250)
again used the original APK binary with the verified hash.

| Check | Observation |
| --- | --- |
| Settings | Settings → Apple Account options → manual sign-in form |
| First local control | Two color bands, JavaScript, visibility, timer and tap |
| iCloud | Sign In tapped at 13 s, field prompt at 34 s |
| Second local control | Fresh page, timer and tap verified |
| Apple Account | Field prompt at 10 s |
| Guest cleanup | Zero processes remaining for this kernel |
| Account authentication | `NOT_RUN` |

Both beta runs used the stock firmware layout without the extra AppOS
image. Changing startup order, Settings entry and recognition together
means the exact cause of the earlier timeout remains uncertain.

## Reproducing the display mode

On an already configured iPhone guest, save any work first. In the
Android iDroid app choose **Settings → Device → Start in safe mode**.
This selects software rendering for one boot. It also skips camera
setup, custom kernel arguments and startup commands. A normal restart
restores the previous configuration. The setting is documented in the
[app resources](https://github.com/tiann/iDroid/blob/46e3bc2528bbeba11e3b49231c7bc1c7a4ced08a/app/res/values/safe_mode.xml).

Open Safari in the guest and visit [iCloud](https://www.icloud.com/).
Select **Sign In** and check for the email or phone prompt. A separate
check uses [Apple Account](https://account.apple.com/sign-in). The
website and Settings are separate sign-in flows.

## Boundaries

This workflow checks only navigation and visible text. It never types,
submits account data or approves a prompt. No firmware, display capture,
free-form OCR, guest storage or raw guest log is uploaded. Test
processes are scoped to a disposable kernel executable and the guest
directory is removed after the run.

Actual input, two-factor verification, session persistence, hardware
rendering on Android and system account registration remain unverified.
The [earlier native Settings observations](netfix-native-auth-20261214.md#combined-interpretation-of-these-six-installations)
are separate from the website display result.

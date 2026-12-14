# NetFix stability candidate

Device evidence: build 00dc119, support bundle 2026-12-14 02:24 MSK. No account data or raw device log is committed.

- The GPU relay failed with EACCES; the abstract display address was globally shared by APKs. Scope it to the real app UID at both ends and authenticate same-UID peers. Keep the existing fallback.
- Do not hold the panel state lock across Canvas acquisition/posting; keep bitmap updates serialized by drawLock.
- Moderate memory pressure: shed only recognizable widget extensions, in small batches; preserve the existing emergency threshold/budget. Protect core account daemons from the non-core emergency path.
- Record native-layer and bitmap delivery separately, distinguish them from actual presentation FPS, and expose the observed hot daemon roles.
- Retain the preceding guard-page/OSLog regression and real errno diagnostics, without changing guest permissions or claiming sign-in is fixed.

## Remaining root causes and device checks

PosterBoard's repeated missing descriptorIdentifiers assertion precedes memory shedding. Do not delete the user's poster store or patch private framework assertions without evidence. Test lock screen, wallpaper selection, and widget behavior, then inspect the remaining descriptor failure. logd needs the actual mprotect errno from the new build. For mediaplaybackd and lockdownd the hot stack must be symbolicated before modifying their wait paths. Bluetooth IPC and vendor haptics need targeted reproductions. Metal shader/format rejections and the camera pipeline require separate GPU regression evidence; this change repairs transport, not shader translation.

Test one signed install without clearing data: boot; 5 minutes untouched, then swipe and fold/unfold, Safari public page, wallpaper/lock screen, camera preview/photo, audio, Bluetooth and a further idle window. Export logs. Compare crash counts, jetsam victims, frame source, temperature/thermal status and CPU under matching conditions.

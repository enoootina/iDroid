# NetFix stability round 4

Device evidence (045803 archive, candidate 8ca34e3): repeated ClockPoster ambient
descriptor assertion (104 exits), 200 accountsd dead-name send failures, and
GPU hint sessions rejected with 35/68 TIDs. The last lookup name in the existing
auth trace is not proof of the identity of the failed destination.

- Balance Mach send references on successful dequeue and discarded receive,
  validate the destination before consuming a dead-name right, and report
  retired receiver/port-generation metadata for genuine dead destinations.
  Preserve normal error returns; never manufacture a successful send or login.
- Backport the semaphore signal/destroy race fix from tiann/iDroid#1584.
- Before a phone boot, with at least three exact previous ClockPoster ambient
  assertions, move only the two poster directories to a one-time backup under
  files/netfix-poster-backup-v1. No deletion, no account changes. This is a
  reversible recovery attempt based on tiann/iDroid#1435, not a proven fix for
  every underlying PosterBoard assertion. Restore by stopping the guest,
  setting aside the regenerated directories, then moving the backed-up
  directories to their original locations.
- Limit GPU hint sessions to 32 live threads, including the reporter, and
  fall back to one reporting thread if the changing worker list is rejected.
  Failed sessions back off for 15 seconds. Frame timing stays visible without
  a performance hint session. Rebuild the GPU host, not just the panel JNI,
  with the exact libraries and headers from the audited signed baseline.
- Existing camera shader translation limitations and the exact media CPU spin
  are not resolved by these changes. Measure on a cool device, unplugged;
  stop the guest if Android reaches CRITICAL thermal status.

All device-side results require a new log. APK signing and unchanged payload
verification remain mandatory.

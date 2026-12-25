# Orbit 1.58-test · iPhone Duo on Galaxy Z Fold7

This branch contains the Android firmware picker, firmware preparation tool, and
ikernel loader used for the 24B91034 preflight. The target is iPhone19,4.
The diagnostic ends before guest execution. A successful file check does not
establish that iOS boots or that a guest PAuth_LR return has executed.

## Test on a phone

1. Open the iPhone Duo screen in Orbit. Select **Выбрать IPSW или trust.zip**.
2. Select your local 24B91034 restore IPSW, or a ZIP with its original
   BuildManifest.plist and Firmware/141-28898-100.dmg.aea.trustcache entries.
3. Select your local, readable 141-28898-100.dmg APFS restore image.
4. Tap **Поделиться логом Duo**. Record the model, build, and the first failing
   stage. Review the log for private information before sharing it.

The picker passes each open document descriptor to fwprep over a private Unix
socket with SCM_RIGHTS. Look for the SHA-384 result for the manifest and static
trust cache, followed by the APFS and executable SHA-256 result. The loader
reports its decision separately for dyld and launchd. It rejects the category 2
launch constraint when authenticated volume provenance is unavailable.
PREFLIGHT_ONLY=1 and LAUNCHD_EXECUTED=0 identify this diagnostic path.

## Source and host test

- Android picker and log: app/src/dev/idroid/panel/DuoVolumeTest.java
- File descriptor handoff: app/src/dev/idroid/panel/FirmwareInstall.java and tools/fwprep/localfd.go
- Original APFS file lookup and integrity checks: tools/fwprep/duo_boot_files.go
- Guest bootstrap, image verification, and page checks: kernel/duo_boot.cpp, kernel/duo_image.cpp, and kernel/duo_pages.cpp

With your own release fixtures, run from the repository root:

```sh
DUO_FIXTURE_ipsw=/absolute/path/to/24B91034.ipsw \
DUO_FIXTURE_dmg=/absolute/path/to/141-28898-100.dmg \
sh tools/fwprep/with-apfs.sh test -run '^TestSelectedDuoDocuments$' -v .
```

This host test exercises already-open files. The Android picker and descriptor
transfer still require a device test. The 1.57-test device log reported EACCES
when reopening a procfs file descriptor; that path was replaced in 1.58-test.

# Orbit 1.59-test on Fold 7

Open the Duo screen and select the 24B91034 IPSW or trust ZIP, followed by the readable 141-28898-100.dmg. The 1.58-test device run passed both document checks.

fwprep reads the original launchd and dyld inodes through the selected APFS descriptor. It seals each verified executable in memory and passes the volume, StaticTrustCache and both sealed executable handles to ikernel. The loader independently identifies the volume superblocks, validates the trust cache and checks the executable seals before inspecting the images. These identifiers cover selected data. The authenticated system-volume decision remains outstanding.

The descriptor diagnostic stops before guest execution. Its current terminal record is PREFLIGHT_ONLY=1 LAUNCHD_EXECUTED=0 PAUTH_LR_RETURN_RETIRED=0. In the separate guest bootstrap path, positive entry and return records are emitted only after the respective instructions retire. This version does not establish a guest PAC context or demonstrate a protected return on the Fold 7.

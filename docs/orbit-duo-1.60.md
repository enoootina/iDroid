# Orbit 1.60-test on Fold 7

The 1.59 phone log confirms receipt of the APFS and trust cache descriptors. Both bootstrap images match their release digests. The remaining admission requirement is the authenticated relationship between the open filesystem and the release system volume. Copying matching superblocks and two file records into another image could pass the identification checks. The loader therefore preserves the category 2 decision.

The live-volume check returns 78 specifically for missing provenance. The picker presents this as a boot admission decision. An invalid image or a transport failure still reports an error. For this build the expected record is DUO_STOP_STAGE=admission DUO_STOP_REASON=VOLUME_PROVENANCE IKERNEL_EXIT=78 LAUNCHD_EXECUTED=0 PAUTH_LR_RETURN_RETIRED=0.

The separate guest dispatcher reports PC and opcode on unsupported instructions. On SVC it also reports the immediate and guest X16. Guest stop records use the retired-entry and authenticated-return witnesses. This version cannot start launchd through the volume picker.

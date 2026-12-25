# Orbit 1.66-test on the Duo bootstrap path

The first interpreted process uses its private five-key PAC context for register
and zero-modifier PAC/AUT, PACGA, XPAC, LR hints and authenticated calls,
branches and returns. Authentication faults stop at the source PC. Checked
calls record the unsigned link and checked returns compare the authenticated
destination against that record. Indirect transfers require a compatible
landing instruction in this bootstrap profile.

The local replay used the original build 24B91034 dyld text, the slide from the
1.65 device log, a synthetic initial stack and a test clock. It passed the
reported PACIA stop, reached an authenticated indirect call and executed a
protected return. The replay stopped at PC 0x104d3dd7c on branch-target
compatibility; the target word was 0xa9402428. It did not enter launchd.
The device log is still needed to compare runtime mappings and branch state.

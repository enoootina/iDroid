# NetFix round 7: socket ABI and receive-right transfer

Evidence: device archive idroid-logs-20261214-134911.zip, build 6a9d19e. The 585
recorded ENOPROTOOPT returns comprise 140 private TCP_INFO, 122 CONNECTION_IDLE,
73 NOWAKEFROMSLEEP, 65 NECP_CLIENTUUID, 53 NOAPNFALLBK, 53 NECP_ATTRIBUTES,
37 TCP_CONNECTION_INFO, 16 IP_DONTFRAG, 12 TRAFFIC_CLASS, 10 DELEGATED_UUID
and 4 DELEGATED. AuthKit accounts for 80 of the observed errors.

- Translate actual Linux TCP_INFO to the XNU public and private wire layouts;
  short buffers get only the available prefix, unavailable measurements remain
  zero. Statistics are approximations where Linux and Darwin count differently.
- Implement IP_DONTFRAG with Linux IP_MTU_DISCOVER, traffic classes through
  SO_PRIORITY, and local socket flag state. Android owns wake and APN selection.
- Keep NECP socket attributes and verified client/flow association in a bounded
  per-process cookie table. Descriptor aliases share state; no arbitrary UUID
  is accepted. This is not a full NECP policy engine, nor an enforcement of
  Apple's domain rules. The native Android network remains in control.
- Preserve explicit denial for identity delegation (14 observed requests);
  the host cannot safely implement XNU's privileged delegation model. Do not
  pretend that another process's identity or entitlement was granted.
- Restore original syncdefaultsd on demand for com.apple.kvsd (8 failed lookups);
  verify actual firmware labels and services in CI, preserve unrelated overrides.
- Wake existing Mach receivers when a live receive right moves, distinguish
  PORT_CHANGED from genuine PORT_DIED, preserve generation checks and honor
  MACH_RCV_INTERRUPT. Tests cover blocked receiver death and transfer.
- Fix the Round 6 auth trace test name collision, and retain every existing gate.
  Add real TCP, option, UUID, TLV, bounds and alias host regression cases.

Unresolved: actual Apple ID server response, first cold WebKit navigation, camera
format 546 / ArgumentBufferTextures / StorageTextureFormat / ImageblockLength,
Samsung's Android framework ADPF warning, and media CPU behavior during active
use. The latest archive was largely background/idle; absence of a busy media
thread does not prove AIO solved it. Widget SIGKILLs are not classified as Jetsam.
No auth, trust, licensing or account security bypass. No raw device logs committed.

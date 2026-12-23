# Orbit P-256 interoperability notes

Scope is the stock iPhone14,7 firmware 24B156 selected by Orbit 1.33. The
installed firmware version was not independently verified. The findings
below are from the unmodified system cache, not a live authentication run.

* CryptoTokenKit's TKLocalSEPRefKey keyType resolves type 4 to
  kSecAttrKeyTypeECSECPrimeRandom. Its keySize table gives 256.
* AppleKeyStore's aks_ref_key_get_public_key uses compact P-256 public
  input and converts it to the full public representation. The compact
  field is only part of a reference. It is not a complete creation reply.
* Apple's [compact point import](https://github.com/apple/corecrypto/blob/main/ccec/src/ccec_import_affine_point.c)
  chooses the smaller Y. A hardware key may not have this representation.
  OrbitP256.compactPublicKey checks for exact round-trip identity and
  rejects a mismatch. Never rotate an existing key to satisfy an encoding.

Run the Java host tests from the repository root with:

```sh
d=$(mktemp -d)
javac --release 8 -d "$d" app/src/dev/idroid/panel/OrbitP256.java app/src/dev/idroid/panel/OrbitCompactStore.java tests/host/OrbitP256Test.java tests/host/OrbitCompactStoreTest.java
java -ea -cp "$d" dev.idroid.panel.OrbitP256Test
java -ea -cp "$d" dev.idroid.panel.OrbitCompactStoreTest
```

The Android-local backend uses a separate random alias per new key, validates
StrongBox origin and purposes on reload, and discards new candidates with
non-representable public points. The limit is eight attempts. No retry on
provider failures. Cleanup failure stops creation and may leave an orphan.
OrbitKeyProbe.lifecycle reopens its own key across launches. A 52-byte
record in Android no-backup storage contains a format marker, UUID and
compact public point. The file is local to the app. It is not a guest
credential or proof of hardware identity. Starting in 1.36, enrollment stores a second copy of this public
record. A missing copy is restored under lock after checking the remaining
record against the Android key. Enrollment stops if the two records
disagree, if either is malformed, or if both are missing but the namespace
still contains a key. Export never repairs or creates records.

The restart fixture runs two enrollment processes and a read-only process
using disposable software keys in a private temporary directory. Hardware
behavior on an Android filesystem still requires device verification.

Orbit 1.35 publishes a synced temporary file with a same-directory move
under the existing lock. The 1.34 hard link is forbidden by Android
app policy. CI denies link and linkat for this test. If directory sync
fails after publication, keep the key and its record together.

There is no guest API, no
persistent guest handle mapping, and no change to AppleKeyStore selector 43
or to attestation. Type 4 remains unsupported for guest calls.

Host tests use a test store and Java EC keys. Only Android can validate
the hardware provider, and only a guest integration test can validate
the iOS account flow.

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
javac --release 8 -d "$d" app/src/dev/idroid/panel/OrbitP256.java tests/host/OrbitP256Test.java
java -ea -cp "$d" dev.idroid.panel.OrbitP256Test
```

This branch only implements public-key conversion. It does not expose
Android aliases to guest code, implement a StrongBox provider for selector
43, change reference-key access controls or attest device identity.
Existing type 4 requests still return unsupported. No claim is made about
the cause of AuthKit or ADI errors.

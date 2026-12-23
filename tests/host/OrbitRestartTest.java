// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import java.util.UUID;

// Process-boundary fixture only. Software test keys live in an isolated
// temporary directory owned and removed by the test. No Android key access.
public final class OrbitRestartTest implements OrbitCompactStore.Backend {
    private final Path home;
    private OrbitRestartTest(Path home) { this.home = home; }

    @Override public boolean hasStoredKey() {
        return Files.exists(home.resolve("created"));
    }

    @Override public PublicKey generate(UUID id) throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
        gen.initialize(new ECGenParameterSpec("secp256r1"));
        for (int attempt=0; attempt<128; ++attempt) {
            KeyPair pair = gen.generateKeyPair();
            try { OrbitP256.compactPublicKey(pair.getPublic()); }
            catch (OrbitP256.NonCompactPoint retry) { continue; }
            Files.write(home.resolve("created"),new byte[]{1},StandardOpenOption.CREATE_NEW);
            Files.write(home.resolve(id+".test-private"),pair.getPrivate().getEncoded(),StandardOpenOption.CREATE_NEW);
            Files.write(home.resolve(id+".test-public"),pair.getPublic().getEncoded(),StandardOpenOption.CREATE_NEW);
            return pair.getPublic();
        }
        throw new AssertionError("Fixture generation failed");
    }

    @Override public KeyPair load(UUID id) throws Exception {
        KeyFactory f = KeyFactory.getInstance("EC");
        return new KeyPair(f.generatePublic(new X509EncodedKeySpec(
            Files.readAllBytes(home.resolve(id+".test-public")))),
            f.generatePrivate(new PKCS8EncodedKeySpec(
            Files.readAllBytes(home.resolve(id+".test-private")))));
    }

    @Override public void remove(UUID id, PublicKey expected) {
        throw new AssertionError("Unexpected removal");
    }

    public static void main(String[] args) throws Exception {
        Path home = Paths.get(args[0]);
        OrbitCompactStore store = new OrbitCompactStore(new OrbitRestartTest(home));
        OrbitCompactStore.Ref ref = store.persistent(home, args[1].equals("enroll"));
        KeyPair pair = store.reopen(ref);
        PublicKey decoded = OrbitP256.expandCompactPublicKey(ref.publicBytes());
        assert OrbitP256.localSignature(pair.getPrivate(), decoded);
        assert OrbitP256.matchesPeer(new KeyPair(decoded,pair.getPrivate()));
        System.out.println("Reopened compact key and verified local signature and ECDH");
    }
}

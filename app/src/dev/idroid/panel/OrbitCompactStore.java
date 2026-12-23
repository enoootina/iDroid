// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.util.UUID;

// Android-local handles only. The store is never selected by a guest request.
final class OrbitCompactStore {
    interface Backend {
        PublicKey generate(UUID id) throws Exception;
        KeyPair load(UUID id) throws Exception;
        void remove(UUID id, PublicKey expected) throws Exception;
    }

    static final class Ref {
        private final UUID id;
        private final byte[] compact;
        private Ref(UUID id, byte[] compact) {
            this.id = id;
            this.compact = compact.clone();
        }
        byte[] publicBytes() { return compact.clone(); }
    }

    static final int LIMIT = 8;
    private final Backend backend;
    OrbitCompactStore(Backend backend) { this.backend = backend; }

    // Only retry a point that cannot be represented without changing Y.
    // KeyStore errors, profile mismatches and failed cleanup stop immediately.
    synchronized Ref create() throws Exception {
        for (int i = 0; i < LIMIT; i++) {
            UUID id = UUID.randomUUID();
            PublicKey original = backend.generate(id);
            boolean retained = false;
            try {
                byte[] compact;
                try {
                    compact = OrbitP256.compactPublicKey(original);
                } catch (OrbitP256.NonCompactPoint e) {
                    continue;
                }
                Ref ref = new Ref(id, compact);
                reopen(ref);
                retained = true;
                return ref;
            } finally {
                if (!retained) backend.remove(id, original);
            }
        }
        throw new InvalidKeyException("Compact key generation limit reached");
    }

    synchronized KeyPair reopen(Ref ref) throws Exception {
        KeyPair pair = backend.load(ref.id);
        if (pair == null || pair.getPrivate() == null ||
                !MessageDigest.isEqual(ref.compact, OrbitP256.compactPublicKey(pair.getPublic())))
            throw new InvalidKeyException("Key identity mismatch");
        return pair;
    }

    synchronized void remove(Ref ref) throws Exception {
        backend.remove(ref.id, OrbitP256.expandCompactPublicKey(ref.compact));
    }
}

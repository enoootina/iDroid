// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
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
        default void syncDirectory(Path home) throws Exception {
            try (FileChannel dir = FileChannel.open(home, StandardOpenOption.READ)) {
                dir.force(true);
            }
        }
    }

    static final class Ref {
        private final UUID id;
        private final byte[] compact;
        final boolean created;
        private Ref(UUID id, byte[] compact, boolean created) {
            this.created = created;
            this.id = id;
            this.compact = compact.clone();
        }
        byte[] publicBytes() { return compact.clone(); }
    }

    // Host-only continuity record. A missing backend key or a changed public
    // point must never trigger automatic re-enrollment.
    private static final int MAGIC = 0x4f434b01;
    private static final int SIZE = 4 + 16 + 32;
    private static final Object gate = new Object();

    private static Ref read(Path path) throws Exception {
        ByteBuffer data = ByteBuffer.allocate(SIZE);
        try (FileChannel in = FileChannel.open(path, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
            if (in.size() != SIZE) throw new IOException("Wrong record length");
            while (data.hasRemaining())
                if (in.read(data) <= 0) throw new IOException("Incomplete record");
        }
        data.flip();
        if (data.getInt() != MAGIC) throw new IOException("Unsupported record version");
        UUID id = new UUID(data.getLong(), data.getLong());
        if (id.version() != 4 || id.variant() != 2) throw new IOException("Invalid key ID");
        byte[] point = new byte[32];
        data.get(point);
        OrbitP256.expandCompactPublicKey(point);
        return new Ref(id, point, false);
    }

    Ref persistent(Path home, boolean enroll) throws Exception {
        synchronized (gate) {
            Path record = home.resolve("orbit-compact-v1.ref");
            if (!enroll) {
                Ref ref = read(record);
                reopen(ref);
                return ref;
            }
            try (FileChannel channel = FileChannel.open(home.resolve("orbit-compact-v1.lock"),
                    StandardOpenOption.CREATE, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS);
                    FileLock lock = channel.lock()) {
                if (!lock.isValid()) throw new IOException("Lock lost");
                Ref old;
                try {
                    old = read(record);
                } catch (NoSuchFileException missing) {
                    if (!Files.notExists(record, LinkOption.NOFOLLOW_LINKS)) throw missing;
                    return enroll(home, record);
                }
                reopen(old);
                return old;
            }
        }
    }

    private Ref enroll(Path home, Path record) throws Exception {
        Path tmp = Files.createTempFile(home, "orbit-compact-", ".tmp");
        Ref ref = null;
        boolean published = false;
        try {
            ref = create();
            ByteBuffer data = ByteBuffer.allocate(SIZE);
            data.putInt(MAGIC).putLong(ref.id.getMostSignificantBits())
                .putLong(ref.id.getLeastSignificantBits()).put(ref.compact);
            data.flip();
            try (FileChannel out = FileChannel.open(tmp, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)) {
                while (data.hasRemaining())
                    if (out.write(data) <= 0) throw new IOException("Stalled write");
                out.force(true);
            }
            // Android's untrusted_app policy denies hard links. All Orbit writers
            // hold the same lock. Move within this directory without REPLACE_EXISTING.
            Files.move(tmp, record);
            published = true;
            // Do not roll back a live key after the record becomes visible.
            backend.syncDirectory(home);
            return ref;
        } finally {
            if (!published) {
                try { Files.deleteIfExists(tmp); }
                finally { if (ref != null) remove(ref); }
            }
        }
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
                Ref ref = new Ref(id, compact, true);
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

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
        boolean hasStoredKey() throws Exception;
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
            Path copy = home.resolve("orbit-compact-v1.copy");
            if (!enroll) {
                Ref old = readIfPresent(record);
                Ref saved = readIfPresent(copy);
                if (old == null && saved == null) throw new NoSuchFileException(record.toString());
                return verified(old, saved);
            }
            try (FileChannel channel = FileChannel.open(home.resolve("orbit-compact-v1.lock"),
                    StandardOpenOption.CREATE, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS);
                    FileLock lock = channel.lock()) {
                if (!lock.isValid()) throw new IOException("Lock lost");
                Ref old = readIfPresent(record);
                Ref saved = readIfPresent(copy);
                if (old == null && saved == null) {
                    // Neither an interrupted enrollment nor a missing local file
                    // grants permission to replace a hardware identity.
                    if (backend.hasStoredKey())
                        throw new InvalidKeyException("Unidentified compact key preserved");
                    Ref fresh = create();
                    publish(home, record, fresh, true);
                    publish(home, copy, fresh, false);
                    return fresh;
                }
                Ref ref = verified(old, saved);
                if (old == null) publish(home, record, ref, false);
                if (saved == null) publish(home, copy, ref, false);
                return ref;
            }
        }
    }

    private Ref verified(Ref old, Ref saved) throws Exception {
        if (old != null && saved != null && (!old.id.equals(saved.id) ||
                !MessageDigest.isEqual(old.compact,saved.compact)))
            throw new InvalidKeyException("Conflicting compact records");
        Ref ref = old != null ? old : saved;
        reopen(ref);
        return ref;
    }

    private static Ref readIfPresent(Path path) throws Exception {
        try {
            return read(path);
        } catch (NoSuchFileException missing) {
            if (!Files.notExists(path, LinkOption.NOFOLLOW_LINKS)) throw missing;
            return null;
        }
    }

    private void publish(Path home, Path record, Ref ref, boolean fresh) throws Exception {
        boolean published = false;
        Path tmp = null;
        try {
            tmp = Files.createTempFile(home, "orbit-compact-", ".tmp");
            ByteBuffer data = ByteBuffer.allocate(SIZE);
            data.putInt(MAGIC).putLong(ref.id.getMostSignificantBits())
                .putLong(ref.id.getLeastSignificantBits()).put(ref.compact);
            data.flip();
            try (FileChannel out = FileChannel.open(tmp, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)) {
                while (data.hasRemaining())
                    if (out.write(data) <= 0) throw new IOException("Stalled write");
                out.force(true);
            }
            Files.move(tmp, record);
            published = true;
            backend.syncDirectory(home);
        } finally {
            if (!published) {
                try { if (tmp != null) Files.deleteIfExists(tmp); }
                finally { if (fresh) remove(ref); }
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

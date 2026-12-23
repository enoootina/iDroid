// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.security.*;
import java.nio.file.*;
import java.security.spec.ECGenParameterSpec;
import java.util.*;

public final class OrbitCompactStoreTest {
    private static final class TestStore implements OrbitCompactStore.Backend {
        final Map<UUID,KeyPair> keys = new HashMap<>();
        final List<KeyPair> queue = new ArrayList<>();
        int creates, removes;
        boolean failLoad, failRemove, failSync;
        Path competingRecord;
        public void syncDirectory(Path home) throws Exception {
            if (failSync) throw new java.io.IOException("Simulated directory sync failure");
            // Windows FileChannel cannot open directories. Exercise injected
            // failures there and retain real directory sync on POSIX hosts.
            if (java.io.File.separatorChar == '/') OrbitCompactStore.Backend.super.syncDirectory(home);
        }
        public boolean hasStoredKey() throws Exception { return !keys.isEmpty(); }
        KeyPair replace;
        public PublicKey generate(UUID id) throws Exception {
            creates++;
            if (competingRecord != null)
                Files.write(competingRecord, new byte[]{9}, StandardOpenOption.CREATE_NEW);
            if (queue.isEmpty()) throw new KeyStoreException();
            KeyPair pair = queue.remove(0);
            assert keys.put(id,pair) == null;
            return pair.getPublic();
        }
        public KeyPair load(UUID id) throws Exception {
            if (failLoad) throw new InvalidKeyException();
            if (replace != null) keys.put(id, replace);
            return keys.get(id);
        }
        public void remove(UUID id, PublicKey expected) throws Exception {
            if (failRemove || !expected.equals(keys.get(id).getPublic()))
                throw new KeyStoreException();
            keys.remove(id);
            removes++;
        }
    }

    interface Work { void run() throws Exception; }
    private static void fails(Class<? extends Exception> type, Work work) throws Exception {
        try { work.run(); } catch (Exception ex) {
            if (type.isInstance(ex)) return;
            throw ex;
        }
        throw new AssertionError("Unexpected success");
    }

    private static void checkRecord(KeyPair good, KeyPair other) throws Exception {
        Path home = Files.createTempDirectory("orbit-home");
        Path path = home.resolve("orbit-compact-v1.ref");
        Path lock = home.resolve("orbit-compact-v1.lock");
        TestStore db = new TestStore();
        OrbitCompactStore store = new OrbitCompactStore(db);
        try {
            fails(NoSuchFileException.class, () -> store.persistent(home,false));
            assert !Files.exists(lock) && db.creates==0;
            db.queue.add(good);
            OrbitCompactStore.Ref initial = store.persistent(home,true);
            assert initial.created;
            assert !new OrbitCompactStore(db).persistent(home,true).created;
            assert !store.persistent(home,false).created;
            byte[] written = Files.readAllBytes(path);
            assert written.length==52;
            assert Arrays.equals(initial.publicBytes(), Arrays.copyOfRange(written,20,52));
            assert Arrays.equals(initial.publicBytes(),
                new OrbitCompactStore(db).persistent(home,false).publicBytes());
            assert Arrays.equals(initial.publicBytes(),store.persistent(home,true).publicBytes());
            assert db.creates==1 && db.removes==0;
            for (int n : new int[]{0,1,51,53,1024}) {
                Files.write(path, Arrays.copyOf(written,n));
                fails(java.io.IOException.class, () -> store.persistent(home,true));
                assert Files.size(path)==n;
            }
            byte[] wrong=written.clone();
            wrong[0]^=1;
            Files.write(path,wrong);
            fails(java.io.IOException.class, () -> store.persistent(home,true));
            Files.write(path,written);
            db.replace=other;
            fails(InvalidKeyException.class, () -> store.persistent(home,true));
            db.replace=null;
            db.keys.clear();
            fails(InvalidKeyException.class, () -> store.persistent(home,true));
            assert Arrays.equals(Files.readAllBytes(path),written);
            Files.delete(path);
            boolean linked = false;
            try {
                Files.createSymbolicLink(path,home.resolve("absent"));
                linked = true;
            } catch (FileSystemException e) {
                if (java.io.File.separatorChar == '/') throw e;
                System.out.println("Skipped symlink check: Windows cannot create link");
            }
            if (linked) {
                fails(java.io.IOException.class, () -> store.persistent(home,true));
                assert Files.isSymbolicLink(path) && db.creates==1 && db.removes==0;
                Files.delete(path);
                System.out.println("Symlink check passed");
            }
            Files.delete(home.resolve("orbit-compact-v1.copy"));
            db.competingRecord=path;
            db.queue.add(good);
            fails(FileAlreadyExistsException.class, () -> store.persistent(home,true));
            assert Arrays.equals(Files.readAllBytes(path),new byte[]{9});
            assert db.keys.isEmpty() && db.removes==1;
            Files.delete(path);
            db.competingRecord=null;
            db.failSync=true;
            db.queue.add(good);
            fails(java.io.IOException.class, () -> store.persistent(home,true));
            assert Files.size(path)==52 && db.keys.size()==1 && db.removes==1;
            db.failSync=false;
            assert !new OrbitCompactStore(db).persistent(home,true).created;
            System.out.println("Collision and post-publication sync failure checks passed");
            System.out.println("Record, read-only, missing, changed and damaged checks passed");
        } finally {
            Files.deleteIfExists(path);
            Files.deleteIfExists(home.resolve("orbit-compact-v1.copy"));
            Files.deleteIfExists(lock);
            Files.delete(home);
        }
    }

    private static void continuity(KeyPair good, KeyPair other) throws Exception {
        Path home = Files.createTempDirectory("orbit-continuity");
        Path primary = home.resolve("orbit-compact-v1.ref");
        Path backup = home.resolve("orbit-compact-v1.copy");
        TestStore db = new TestStore();
        db.queue.add(good);
        db.queue.add(other);
        try {
            OrbitCompactStore.Ref initial = new OrbitCompactStore(db).persistent(home,true);
            byte[] written = Files.readAllBytes(primary);
            Files.delete(primary);
            OrbitCompactStore.Ref next = new OrbitCompactStore(db).persistent(home,true);
            assert db.creates==1 && !next.created : "Unexpected second StrongBox key";
            assert Arrays.equals(initial.publicBytes(), next.publicBytes());
            assert Arrays.equals(written, Files.readAllBytes(primary));
            Files.delete(backup);
            new OrbitCompactStore(db).persistent(home,false);
            assert Files.notExists(backup);
            new OrbitCompactStore(db).persistent(home,true);
            assert Arrays.equals(written,Files.readAllBytes(backup));
            byte[] changed = written.clone();
            changed[4]^=1;
            Files.write(backup,changed);
            fails(InvalidKeyException.class, () -> new OrbitCompactStore(db).persistent(home,true));
            Files.write(backup,written);
            Files.delete(primary);
            db.replace=other;
            fails(InvalidKeyException.class, () -> new OrbitCompactStore(db).persistent(home,true));
            assert Files.notExists(primary);
            db.replace=null;
            Files.delete(backup);
            fails(InvalidKeyException.class, () -> new OrbitCompactStore(db).persistent(home,true));
            assert db.creates==1 && db.removes==0;
            assert Files.notExists(primary) && Files.notExists(backup);
            System.out.println("Missing record, migration, conflicting copies and orphan preservation passed");
        } finally {
            Files.deleteIfExists(primary);
            Files.deleteIfExists(backup);
            Files.deleteIfExists(home.resolve("orbit-compact-v1.lock"));
            Files.delete(home);
        }
    }

    private static void readOnly(KeyPair good) throws Exception {
        Path home = Files.createTempDirectory("orbit-readonly");
        Path primary = home.resolve("orbit-compact-v1.ref");
        Path backup = home.resolve("orbit-compact-v1.copy");
        TestStore db = new TestStore();
        UUID id = UUID.randomUUID();
        db.keys.put(id, good);
        OrbitCompactStore store = new OrbitCompactStore(db);
        byte[] point = OrbitP256.compactPublicKey(good.getPublic());
        byte[] record = java.nio.ByteBuffer.allocate(52).putInt(0x4f434b01)
            .putLong(id.getMostSignificantBits()).putLong(id.getLeastSignificantBits())
            .put(point).array();
        try {
            Files.write(primary, record);
            assert Arrays.equals(point, store.persistent(home,false).publicBytes());
            assert Files.notExists(backup);
            byte[] changed = record.clone();
            changed[4] ^= 1;
            Files.write(backup, changed);
            fails(InvalidKeyException.class, () -> store.persistent(home,false));
            Files.write(backup, new byte[1]);
            fails(java.io.IOException.class, () -> store.persistent(home,false));
            Files.write(backup, record);
            Files.delete(primary);
            assert Arrays.equals(point, store.persistent(home,false).publicBytes());
            assert Files.notExists(primary);
            db.keys.clear();
            fails(InvalidKeyException.class, () -> store.persistent(home,false));
            assert db.creates==0 && db.removes==0;
            assert Arrays.equals(record, Files.readAllBytes(backup));
            System.out.println("Read-only continuity checks passed");
        } finally {
            Files.deleteIfExists(primary);
            Files.deleteIfExists(backup);
            Files.delete(home);
        }
    }

    public static void main(String[] args) throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
        gen.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair good = null, other = null, high = null;
        for (int i=0; i<128 && (other==null || high==null); i++) {
            KeyPair key = gen.generateKeyPair();
            try {
                OrbitP256.compactPublicKey(key.getPublic());
                if (good == null) good=key;
                else other=key;
            } catch (OrbitP256.NonCompactPoint e) { high=key; }
        }
        assert good!=null && other!=null && high!=null;
        TestStore db = new TestStore();
        OrbitCompactStore store = new OrbitCompactStore(db);
        UUID keep = UUID.randomUUID();
        db.keys.put(keep, other);
        readOnly(good);
        continuity(good,other);
        checkRecord(good, other);
        db.queue.add(high);
        db.queue.add(good);
        OrbitCompactStore.Ref ref = store.create();
        assert db.creates==2 && db.removes==1 && db.keys.size()==2;
        byte[] copy = ref.publicBytes();
        copy[0] ^= 1;
        assert !Arrays.equals(copy,ref.publicBytes());
        KeyPair opened = new OrbitCompactStore(db).reopen(ref);
        PublicKey decoded = OrbitP256.expandCompactPublicKey(ref.publicBytes());
        assert OrbitP256.localSignature(opened.getPrivate(), decoded);
        assert OrbitP256.matchesPeer(new KeyPair(decoded,opened.getPrivate()));
        store.remove(ref);
        fails(InvalidKeyException.class, () -> store.reopen(ref));
        assert db.keys.size()==1 && db.keys.get(keep)==other;

        for (int i=0;i<OrbitCompactStore.LIMIT;i++) db.queue.add(high);
        fails(InvalidKeyException.class, store::create);
        assert db.creates==2+OrbitCompactStore.LIMIT && db.keys.size()==1;
        fails(KeyStoreException.class, store::create);
        assert db.creates==3+OrbitCompactStore.LIMIT;
        db.failLoad=true;
        db.queue.add(good);
        fails(InvalidKeyException.class, store::create);
        assert db.keys.size()==1 && db.queue.isEmpty();
        db.failLoad=false;
        gen.initialize(new ECGenParameterSpec("secp384r1"));
        db.queue.add(gen.generateKeyPair());
        fails(InvalidKeyException.class, store::create);
        assert db.keys.size()==1;

        db.queue.add(good);
        OrbitCompactStore.Ref swapped=store.create();
        db.replace=other;
        fails(InvalidKeyException.class, () -> store.reopen(swapped));
        fails(KeyStoreException.class, () -> store.remove(swapped));
        assert db.keys.size()==2 && db.keys.get(keep)==other;
        db.replace=null;
        db.failRemove=true;
        db.queue.add(high);
        db.queue.add(good);
        fails(KeyStoreException.class, store::create);
        assert db.queue.size()==1 && db.keys.get(keep)==other;
        System.out.println("Compact store: lifecycle, signatures, agreement, retry and failure checks passed");
    }
}

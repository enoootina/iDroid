// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.util.*;

public final class OrbitCompactStoreTest {
    private static final class TestStore implements OrbitCompactStore.Backend {
        final Map<UUID,KeyPair> keys = new HashMap<>();
        final List<KeyPair> queue = new ArrayList<>();
        int creates, removes;
        boolean failLoad, failRemove;
        KeyPair replace;
        public PublicKey generate(UUID id) throws Exception {
            creates++;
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

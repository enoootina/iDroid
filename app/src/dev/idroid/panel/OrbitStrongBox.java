// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;

import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.UUID;

// API 31+. No software fallback. Never accept caller-supplied alias strings.
final class OrbitStrongBox implements OrbitCompactStore.Backend {
    private static final int REQUIRED = KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_AGREE_KEY;
    private static String alias(UUID id) { return "orbit.compact.v1." + id; }

    private static KeyStore open() throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        return store;
    }

    @Override public void syncDirectory(java.nio.file.Path home) throws Exception {
        java.io.FileDescriptor fd = android.system.Os.open(home.toString(),
            android.system.OsConstants.O_RDONLY |
            android.system.OsConstants.O_NOFOLLOW | android.system.OsConstants.O_CLOEXEC, 0);
        try {
            if (!android.system.OsConstants.S_ISDIR(android.system.Os.fstat(fd).st_mode))
                throw new java.io.IOException("Not a directory");
            android.system.Os.fsync(fd);
        }
        finally { android.system.Os.close(fd); }
    }

    @Override public boolean hasStoredKey() throws Exception {
        java.util.Enumeration<String> names = open().aliases();
        while (names.hasMoreElements())
            if (names.nextElement().startsWith("orbit.compact.v1.")) return true;
        return false;
    }

    @Override public PublicKey generate(UUID id) throws Exception {
        String name = alias(id);
        if (open().containsAlias(name)) throw new KeyStoreException("Alias collision");
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", "AndroidKeyStore");
        generator.initialize(new KeyGenParameterSpec.Builder(name, REQUIRED | KeyProperties.PURPOSE_VERIFY)
            .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256).setIsStrongBoxBacked(true).build());
        return generator.generateKeyPair().getPublic();
    }

    @Override public KeyPair load(UUID id) throws Exception {
        String name = alias(id);
        KeyStore store = open();
        Certificate cert = store.getCertificate(name);
        PrivateKey key = (PrivateKey) store.getKey(name, null);
        if (cert == null || key == null || key.getFormat() != null)
            throw new InvalidKeyException("Missing or exportable private key");
        KeyInfo info = KeyFactory.getInstance("EC", "AndroidKeyStore").getKeySpec(key, KeyInfo.class);
        if (!OrbitP256.profile(info.getSecurityLevel(), KeyProperties.SECURITY_LEVEL_STRONGBOX,
                info.getKeySize(), info.getPurposes(), REQUIRED) ||
                info.getOrigin() != KeyProperties.ORIGIN_GENERATED ||
                !name.equals(info.getKeystoreAlias()))
            throw new InvalidKeyException("Unexpected StrongBox profile");
        return new KeyPair(cert.getPublicKey(), key);
    }

    @Override public void remove(UUID id, PublicKey expected) throws Exception {
        String name = alias(id);
        KeyStore store = open();
        Certificate cert = store.getCertificate(name);
        if (cert == null || !OrbitP256.compatible(expected) ||
                !OrbitP256.compatible(cert.getPublicKey()) ||
                !((java.security.interfaces.ECPublicKey) expected).getW().equals(
                    ((java.security.interfaces.ECPublicKey) cert.getPublicKey()).getW()))
            throw new KeyStoreException("Refusing to delete mismatched entry");
        store.deleteEntry(name);
        if (store.containsAlias(name)) throw new KeyStoreException("Cleanup incomplete");
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import android.content.Context;
import android.content.pm.PackageManager;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;

import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.spec.ECGenParameterSpec;
import java.security.MessageDigest;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.file.Files;

// Isolated Android-side continuity check. The guest never sees this test
// key and cannot supply messages to be signed. Never touch aks.key.
final class OrbitKeyProbe {
    private OrbitKeyProbe() {}
    private static volatile String status = "not-started";
    private static final java.util.concurrent.atomic.AtomicLong generation =
        new java.util.concurrent.atomic.AtomicLong();

    static synchronized void start(Context c) {
        long boot = generation.incrementAndGet();
        status = "pending";
        try {
            Context app = c.getApplicationContext();
            new Thread(() -> {
                String result;
                try {
                    result = check(app, true);
                } catch (Exception | LinkageError failure) {
                    result = "unavailable";
                }
                synchronized (OrbitKeyProbe.class) {
                    if (generation.get() == boot) status = result;
                }
            }, "orbit-key-check").start();
        } catch (RuntimeException failure) {
            status = "worker-unavailable";
        }
    }

    static String run(Context c) {
        // A reattached panel did not start a new guest. Never turn a later
        // read in the same process into evidence of a second guest boot.
        String boot = status;
        String read;
        try {
            read = "pending".equals(boot) ? "busy" : check(c, false);
        } catch (Exception | LinkageError failure) {
            read = "unavailable";
        }
        return "Android P-256 local continuity only\n[guest-start]\n" + boot
            + "\n[export-read-only]\n" + read + "\n";
    }

    private static final Object workerLock = new Object();
    private static String check(Context c, boolean enroll) throws Exception {
        synchronized (workerLock) { return checkLocked(c, enroll); }
    }

    private static String checkLocked(Context c, boolean enroll) throws Exception {
        boolean strong = Build.VERSION.SDK_INT >= 28 &&
            c.getPackageManager().hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE);
        String normal = test(c, false, enroll);
        String report = "default=" + normal + "\nstrongbox=" + (strong ? test(c, true, enroll) : "not-advertised");
        if (strong) report += "\nstrongbox-ecdh=" + (Build.VERSION.SDK_INT < 31 ? "api-unavailable" : test(c, true, enroll, true, false));
        // Independent, locally generated challenges only. No guest key material.
        if (strong && Build.VERSION.SDK_INT >= 31)
            report += "\nstrongbox-sign-ecdh=" + test(c, true, enroll, true, true);
        if (enroll && strong && Build.VERSION.SDK_INT >= 31)
            report += "\nstrongbox-lifecycle=" + lifecycle();
        return report;
    }

    // Never use guest names, persistent probe aliases or a software fallback.
    // Exercise a new StrongBox key independently of previously pinned keys.
    private static String lifecycle() {
        String alias = "orbit.selftest.transient." + java.util.UUID.randomUUID();
        KeyStore store = null;
        boolean created = false;
        String step = "open", result;
        try {
            store = KeyStore.getInstance("AndroidKeyStore");
            store.load(null);
            if (store.containsAlias(alias)) return "collision";
            int required = KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_AGREE_KEY;
            step = "generate";
            KeyPairGenerator gen = KeyPairGenerator.getInstance("EC", "AndroidKeyStore");
            gen.initialize(new KeyGenParameterSpec.Builder(alias, required | KeyProperties.PURPOSE_VERIFY)
                .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256).setIsStrongBoxBacked(true).build());
            java.security.PublicKey original = gen.generateKeyPair().getPublic();
            created = true;
            step = "reload";
            KeyStore reopened = KeyStore.getInstance("AndroidKeyStore");
            reopened.load(null);
            PrivateKey key = (PrivateKey) reopened.getKey(alias, null);
            java.security.PublicKey pub = reopened.getCertificate(alias).getPublicKey();
            step = "profile";
            KeyInfo info = KeyFactory.getInstance("EC", "AndroidKeyStore").getKeySpec(key, KeyInfo.class);
            if (!OrbitP256.profile(info.getSecurityLevel(), KeyProperties.SECURITY_LEVEL_STRONGBOX,
                    info.getKeySize(), info.getPurposes(), required) || key.getFormat() != null ||
                    !OrbitP256.compatible(pub) || !MessageDigest.isEqual(original.getEncoded(), pub.getEncoded()))
                throw new java.security.InvalidKeyException();
            step = "agreement";
            if (!OrbitP256.matchesPeer(new java.security.KeyPair(pub,key))) throw new java.security.InvalidKeyException();
            step = "signature";
            if (!OrbitP256.localSignature(key,pub)) throw new java.security.SignatureException();
            result = "verified";
        } catch (Exception | LinkageError failure) {
            result = "failed-at-" + step;
        } finally {
            if (created) {
                try {
                    store.deleteEntry(alias);
                    if (store.containsAlias(alias)) result = "cleanup-incomplete";
                } catch (Exception | LinkageError failure) {
                    result = "cleanup-failed";
                }
            }
        }
        return result;
    }

    private static String test(Context c, boolean strong, boolean enroll) {
        return test(c, strong, enroll, false, true);
    }

    private static String test(Context c, boolean strong, boolean enroll, boolean agree, boolean sign) {
        String alias = agree && sign ? "orbit.selftest.v1.dual" : agree ? "orbit.selftest.v1.ecdh" : "orbit.selftest.v1." + (strong ? "strong" : "default");
        String step = "open";
        try {
            File marker = new File(c.getNoBackupFilesDir(), alias + ".sha256");
            KeyStore store = KeyStore.getInstance("AndroidKeyStore");
            store.load(null);
            boolean exists = store.containsAlias(alias);
            boolean pinned = Files.exists(marker.toPath());
            if (!pinned && !Files.notExists(marker.toPath())) return "marker-inaccessible";
            if (!exists && pinned) return "key-missing-preserved";
            if (!pinned && !enroll) return exists ? "marker-missing" : "not-enrolled";
            if (!exists) {
                step = "generate";
                KeyGenParameterSpec.Builder spec = new KeyGenParameterSpec.Builder(alias,
                    (agree ? KeyProperties.PURPOSE_AGREE_KEY : 0) |
                    (sign ? KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY : 0))
                    .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"));
                if (sign) spec.setDigests(KeyProperties.DIGEST_SHA256);
                if (strong && Build.VERSION.SDK_INT >= 28) spec.setIsStrongBoxBacked(true);
                KeyPairGenerator gen = KeyPairGenerator.getInstance("EC", "AndroidKeyStore");
                gen.initialize(spec.build());
                gen.generateKeyPair();
            }
            step = "reload";
            store = KeyStore.getInstance("AndroidKeyStore");
            store.load(null);
            PrivateKey key = (PrivateKey) store.getKey(alias, null);
            java.security.PublicKey pub = store.getCertificate(alias).getPublicKey();
            byte[] fingerprint = MessageDigest.getInstance("SHA-256").digest(pub.getEncoded());
            if (pinned && (marker.length() != fingerprint.length ||
                    !MessageDigest.isEqual(fingerprint, Files.readAllBytes(marker.toPath()))))
                return "mismatch-preserved";
            step = "profile";
            if (!OrbitP256.compatible(pub) || key.getFormat() != null) return "unexpected-key";
            String level = "unknown";
            if (Build.VERSION.SDK_INT >= 31) {
                KeyInfo info = KeyFactory.getInstance("EC", "AndroidKeyStore").getKeySpec(key, KeyInfo.class);
                int need = (agree ? KeyProperties.PURPOSE_AGREE_KEY : 0) |
                    (sign ? KeyProperties.PURPOSE_SIGN : 0);
                if (!OrbitP256.profile(info.getSecurityLevel(),
                        strong ? KeyProperties.SECURITY_LEVEL_STRONGBOX : info.getSecurityLevel(),
                        info.getKeySize(), info.getPurposes(), need)) return "unexpected-profile";
                level = Integer.toString(info.getSecurityLevel());
            }
            if (agree) {
                step = "agreement";
                if (!OrbitP256.matchesPeer(new java.security.KeyPair(pub, key))) return "agreement-failed";
            }
            if (sign) {
                step = "signature";
                if (!OrbitP256.localSignature(key,pub)) return "signature-check-failed";
            }
            if (!pinned) {
                step = "pin";
                File temp = File.createTempFile("orbit-check", ".tmp", c.getNoBackupFilesDir());
                try {
                    try (FileOutputStream stream = new FileOutputStream(temp)) {
                        stream.write(fingerprint);
                        stream.getFD().sync();
                    }
                    Files.move(temp.toPath(), marker.toPath());
                } finally {
                    temp.delete();
                }
            }
            return (pinned ? "verified" : exists ? "enrolled-existing" : "created") + " level=" + level;
        } catch (Exception | LinkageError failed) {
            return "failed-at-" + step;
        }
    }
}

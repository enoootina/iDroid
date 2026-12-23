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
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.SecureRandom;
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
        if (strong && enroll) report += "\nstrongbox-ecdh=" + agreement();
        return report;
    }

    // Test ECDH only with our own disposable keys. No input from the guest.
    private static String agreement() {
        if (Build.VERSION.SDK_INT < 31) return "api-unavailable";
        String alias = "orbit.ecdh.probe." + java.util.UUID.randomUUID();
        KeyStore store = null;
        boolean cleanup = false;
        String step = "open", result = "failed";
        try {
            store = KeyStore.getInstance("AndroidKeyStore");
            store.load(null);
            if (store.containsAlias(alias)) return "collision";
            step = "generate";
            KeyPairGenerator gen = KeyPairGenerator.getInstance("EC", "AndroidKeyStore");
            gen.initialize(new KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_AGREE_KEY)
                .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                .setIsStrongBoxBacked(true).build());
            cleanup = true;
            java.security.KeyPair pair = gen.generateKeyPair();
            step = "level";
            KeyInfo info = KeyFactory.getInstance("EC", "AndroidKeyStore")
                .getKeySpec(pair.getPrivate(), KeyInfo.class);
            if (info.getSecurityLevel() != KeyProperties.SECURITY_LEVEL_STRONGBOX) {
                result = "unexpected-level";
            } else {
                step = "agreement";
                result = matchesPeer(pair) ? "verified level=2" : "mismatch";
            }
        } catch (Exception | LinkageError failed) {
            result = "failed-at-" + step;
        } finally {
            if (cleanup && store != null) {
                try {
                    store.deleteEntry(alias);
                    if (store.containsAlias(alias)) result += " cleanup-failed";
                } catch (Exception | LinkageError failure) {
                    result += " cleanup-failed";
                }
            }
        }
        return result;
    }

    private static boolean matchesPeer(java.security.KeyPair pair) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        java.security.KeyPair peer = generator.generateKeyPair();
        javax.crypto.KeyAgreement a = javax.crypto.KeyAgreement.getInstance("ECDH");
        javax.crypto.KeyAgreement b = javax.crypto.KeyAgreement.getInstance("ECDH");
        a.init(pair.getPrivate());
        b.init(peer.getPrivate());
        a.doPhase(peer.getPublic(), true);
        b.doPhase(pair.getPublic(), true);
        byte[] left = null, right = null;
        try {
            left = a.generateSecret();
            right = b.generateSecret();
            return left.length == 32 && MessageDigest.isEqual(left, right);
        } finally {
            if (left != null) java.util.Arrays.fill(left, (byte) 0);
            if (right != null) java.util.Arrays.fill(right, (byte) 0);
        }
    }

    private static String test(Context c, boolean strong, boolean enroll) {
        String alias = "orbit.selftest.v1." + (strong ? "strong" : "default");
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
                    KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY)
                    .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256);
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
            step = "sign";
            byte[] sample = new byte[32];
            new SecureRandom().nextBytes(sample);
            Signature sig = Signature.getInstance("SHA256withECDSA");
            sig.initSign(key);
            sig.update(sample);
            byte[] signature = sig.sign();
            step = "verify";
            Signature verify = Signature.getInstance("SHA256withECDSA");
            verify.initVerify(pub);
            verify.update(sample);
            if (!verify.verify(signature)) return "verification-failed";
            step = "level";
            String level = "unknown";
            if (Build.VERSION.SDK_INT >= 31) {
                KeyInfo info = KeyFactory.getInstance("EC", "AndroidKeyStore").getKeySpec(key, KeyInfo.class);
                level = Integer.toString(info.getSecurityLevel());
                if (strong && info.getSecurityLevel() != KeyProperties.SECURITY_LEVEL_STRONGBOX)
                    return "unexpected-level";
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

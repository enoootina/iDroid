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
import java.util.UUID;

// Diagnostic only. Runs on the archive worker. Never imports or opens guest keys.
final class OrbitKeyProbe {
    private OrbitKeyProbe() {}

    static String run(Context c) {
        try {
            boolean strong = Build.VERSION.SDK_INT >= 28 &&
                c.getPackageManager().hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE);
            return "P-256 temporary key test\ndefault=" + check(false) +
                "\nstrongbox=" + (strong ? check(true) : "not-advertised") + "\n";
        } catch (RuntimeException | LinkageError unavailable) {
            return "probe unavailable\n";
        }
    }

    private static String check(boolean strong) {
        String alias = "orbit.diagnostic." + UUID.randomUUID();
        KeyStore store = null;
        boolean cleanup = false;
        String result = "failed";
        String step = "open";
        try {
            store = KeyStore.getInstance("AndroidKeyStore");
            store.load(null);
            if (store.containsAlias(alias)) return "collision";
            step = "generate";
            KeyGenParameterSpec.Builder spec = new KeyGenParameterSpec.Builder(alias,
                KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY)
                .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256);
            if (strong && Build.VERSION.SDK_INT >= 28) spec.setIsStrongBoxBacked(true);
            KeyPairGenerator gen = KeyPairGenerator.getInstance("EC", "AndroidKeyStore");
            gen.initialize(spec.build());
            cleanup = true;
            gen.generateKeyPair();
            step = "reload";
            PrivateKey key = (PrivateKey) store.getKey(alias, null);
            step = "sign";
            byte[] sample = {79, 114, 98, 105, 116};
            Signature sig = Signature.getInstance("SHA256withECDSA");
            sig.initSign(key);
            sig.update(sample);
            byte[] signed = sig.sign();
            step = "verify";
            Signature verify = Signature.getInstance("SHA256withECDSA");
            verify.initVerify(store.getCertificate(alias).getPublicKey());
            verify.update(sample);
            result = verify.verify(signed) ? "ok" : "verification-failed";
            step = "level";
            if (Build.VERSION.SDK_INT >= 31) {
                KeyInfo info = KeyFactory.getInstance("EC", "AndroidKeyStore")
                    .getKeySpec(key, KeyInfo.class);
                result += " level=" + info.getSecurityLevel();
            }
        } catch (Exception | LinkageError failed) {
            result = "level".equals(step) ? result + " level=unknown" : "failed-at-" + step;
        } finally {
            if (cleanup && store != null) {
                try {
                    store.deleteEntry(alias);
                    if (store.containsAlias(alias)) result += " cleanup-failed";
                } catch (Exception | LinkageError failed) {
                    result += " cleanup-failed";
                }
            }
        }
        return result;
    }
}

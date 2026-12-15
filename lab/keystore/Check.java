// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.keystorelab;

import android.app.Instrumentation;
import android.app.KeyguardManager;
import android.os.Bundle;
import android.security.keystore.*;
import java.security.*;
import java.security.spec.ECGenParameterSpec;

public final class Check extends Instrumentation {
    private static final String STORE = "AndroidKeyStore", NAME = "temporary-local-test";
    private String phase;

    @Override public void onCreate(Bundle b) {
        super.onCreate(b);
        phase = b.getString("phase");
        start();
    }

    private void create(boolean gated) throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC", STORE);
        KeyGenParameterSpec.Builder spec = new KeyGenParameterSpec.Builder(
                NAME, KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY)
                .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256);
        if (gated) spec.setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(30, KeyProperties.AUTH_DEVICE_CREDENTIAL);
        gen.initialize(spec.build());
        gen.generateKeyPair();
    }

    @Override public void onStart() {
        Bundle report = new Bundle();
        try {
            KeyStore store = KeyStore.getInstance(STORE);
            store.load(null);
            if ("create".equals(phase)) {
                if (store.containsAlias(NAME)) throw new IllegalStateException();
                create(false);
            } else if (!"reload".equals(phase)) throw new IllegalArgumentException();
            PrivateKey key = (PrivateKey) store.getKey(NAME, null);
            PublicKey pub = store.getCertificate(NAME).getPublicKey();
            KeyInfo info = KeyFactory.getInstance("EC", STORE).getKeySpec(key, KeyInfo.class);
            if (key.getEncoded() != null) throw new IllegalStateException();
            byte[] data = new byte[32];
            new SecureRandom().nextBytes(data);
            Signature sig = Signature.getInstance("SHA256withECDSA");
            sig.initSign(key);
            sig.update(data);
            byte[] value = sig.sign();
            sig.initVerify(pub);
            sig.update(data);
            if (!sig.verify(value)) throw new IllegalStateException();
            data[0] ^= 1;
            sig.initVerify(pub);
            sig.update(data);
            if (sig.verify(value)) throw new IllegalStateException();
            report.putInt("level", info.getSecurityLevel());
            if ("reload".equals(phase)) {
                store.deleteEntry(NAME);
                if (store.containsAlias(NAME)) throw new IllegalStateException();
                boolean secure = getTargetContext().getSystemService(KeyguardManager.class).isDeviceSecure();
                report.putBoolean("secureLock", secure);
                try {
                    create(true);
                    report.putString("credentialKey", "created");
                } catch (InvalidAlgorithmParameterException | IllegalStateException | ProviderException e) {
                    report.putString("credentialKey", e.getClass().getSimpleName());
                } finally {
                    store.deleteEntry(NAME);
                }
            }
            report.putString("result", "PASS_" + phase);
            finish(-1, report);
        } catch (Exception e) {
            report.putString("errorClass", e.getClass().getSimpleName());
            finish(0, report);
        }
    }
}

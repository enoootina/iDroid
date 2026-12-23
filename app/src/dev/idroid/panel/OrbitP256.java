// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.security.AlgorithmParameters;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.PrivateKey;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPublicKeySpec;

// Local key compatibility only. No private-key serialization or guest inputs.
final class OrbitP256 {
    private OrbitP256() {}

    static boolean localSignature(PrivateKey key, java.security.PublicKey pub) throws Exception {
        byte[] sample = new byte[32];
        new SecureRandom().nextBytes(sample);
        Signature sig = Signature.getInstance("SHA256withECDSA");
        sig.initSign(key);
        sig.update(sample);
        byte[] signature = sig.sign();
        Signature verify = Signature.getInstance("SHA256withECDSA");
        verify.initVerify(pub);
        verify.update(sample);
        if (!verify.verify(signature)) return false;
        sample[0] ^= 1;
        verify.initVerify(pub);
        verify.update(sample);
        return !verify.verify(signature);
    }

    static boolean matchesPeer(java.security.KeyPair pair) throws Exception {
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

    static boolean compatible(PublicKey publicKey) throws Exception {
        if (!(publicKey instanceof ECPublicKey)) return false;
        ECPublicKey key = (ECPublicKey) publicKey;
        AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
        params.init(new ECGenParameterSpec("secp256r1"));
        ECParameterSpec expected = params.getParameterSpec(ECParameterSpec.class);
        ECParameterSpec actual = key.getParams();
        if (actual == null || !expected.getCurve().equals(actual.getCurve()) ||
                !expected.getGenerator().equals(actual.getGenerator()) ||
                !expected.getOrder().equals(actual.getOrder()) ||
                expected.getCofactor() != actual.getCofactor()) return false;
        ECPublicKey decoded = (ECPublicKey) KeyFactory.getInstance("EC").generatePublic(
            new ECPublicKeySpec(key.getW(), expected));
        return decoded.getW().equals(key.getW());
    }

    static boolean profile(int level, int expectedLevel, int size, int purposes, int required) {
        return level == expectedLevel && size == 256 && required != 0 &&
            (purposes & required) == required;
    }
}

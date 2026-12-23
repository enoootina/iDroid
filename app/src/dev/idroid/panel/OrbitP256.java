// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.math.BigInteger;
import java.security.InvalidKeyException;
import java.security.spec.ECFieldFp;
import java.security.spec.ECPoint;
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

    static final class NonCompactPoint extends InvalidKeyException {
        private static final long serialVersionUID = 1L;
        NonCompactPoint() { super("No lossless compact representation"); }
    }

    // Apple corecrypto CCEC_FORMAT_COMPACT uses a 32-byte unsigned X and
    // reconstructs the smaller Y. Never silently change the signing identity.
    // Accept public data only. No private-key access or alternate-key fallback.
    static byte[] compactPublicKey(PublicKey publicKey) throws Exception {
        if (!compatible(publicKey)) throw new InvalidKeyException("Expected P-256");
        ECPublicKey key = (ECPublicKey) publicKey;
        ECPoint point = key.getW();
        BigInteger p = ((ECFieldFp)key.getParams().getCurve().getField()).getP();
        BigInteger x = point.getAffineX(), y = point.getAffineY();
        if (x.signum() < 0 || x.compareTo(p) >= 0 || y.signum() < 0 || y.compareTo(p) >= 0)
            throw new InvalidKeyException("Coordinates outside field");
        if (y.compareTo(p.subtract(y)) > 0) throw new NonCompactPoint();
        byte[] raw = x.toByteArray();
        byte[] encoded = new byte[32];
        int count = Math.min(raw.length, encoded.length);
        System.arraycopy(raw, raw.length - count, encoded, encoded.length - count, count);
        if (!expandCompactPublicKey(encoded).getW().equals(point))
            throw new InvalidKeyException("Public key mismatch");
        return encoded;
    }

    static ECPublicKey expandCompactPublicKey(byte[] encoded) throws Exception {
        if (encoded == null || encoded.length != 32)
            throw new InvalidKeyException("Expected 32 public bytes");
        AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
        params.init(new ECGenParameterSpec("secp256r1"));
        ECParameterSpec spec = params.getParameterSpec(ECParameterSpec.class);
        java.security.spec.EllipticCurve curve = spec.getCurve();
        BigInteger p = ((ECFieldFp)curve.getField()).getP();
        BigInteger x = new BigInteger(1, encoded);
        if (x.compareTo(p) >= 0) throw new InvalidKeyException("X outside field");
        // P-256 has p = 3 mod 4. All operands here are public coordinates.
        BigInteger rhs = x.pow(3).add(curve.getA().multiply(x)).add(curve.getB()).mod(p);
        BigInteger y = rhs.modPow(p.add(BigInteger.ONE).shiftRight(2), p);
        if (!y.multiply(y).mod(p).equals(rhs))
            throw new InvalidKeyException("Not a P-256 point");
        ECPoint point = new ECPoint(x, y.min(p.subtract(y)));
        return (ECPublicKey) KeyFactory.getInstance("EC").generatePublic(
            new ECPublicKeySpec(point, spec));
    }

    static boolean profile(int level, int expectedLevel, int size, int purposes, int required) {
        return level == expectedLevel && size == 256 && required != 0 &&
            (purposes & required) == required;
    }
}

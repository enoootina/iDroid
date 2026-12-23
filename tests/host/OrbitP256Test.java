// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;

public class OrbitP256Test {
    public static void main(String[] args) throws Exception {
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
        ec.initialize(new ECGenParameterSpec("secp256r1"));
        java.security.KeyPair pair = ec.generateKeyPair();
        assert OrbitP256.compatible(pair.getPublic());
        assert OrbitP256.localSignature(pair.getPrivate(),pair.getPublic());
        assert !OrbitP256.localSignature(pair.getPrivate(),ec.generateKeyPair().getPublic());
        assert OrbitP256.matchesPeer(pair);
        // P-256 base point and its opposite share X. Only the base point
        // has the canonical Y. Exercise both cases on every run.
        java.security.spec.ECParameterSpec spec =
            ((java.security.interfaces.ECPublicKey)pair.getPublic()).getParams();
        java.security.spec.ECPoint g = spec.getGenerator();
        java.security.KeyFactory factory = java.security.KeyFactory.getInstance("EC");
        java.security.PublicKey base = factory.generatePublic(
            new java.security.spec.ECPublicKeySpec(g, spec));
        byte[] gx = OrbitP256.compactPublicKey(base);
        assert java.util.Arrays.equals(gx, g.getAffineX().toByteArray());
        assert OrbitP256.expandCompactPublicKey(gx).getW().equals(g);
        java.math.BigInteger prime =
            ((java.security.spec.ECFieldFp)spec.getCurve().getField()).getP();
        java.security.spec.ECPoint opposite =
            new java.security.spec.ECPoint(g.getAffineX(), prime.subtract(g.getAffineY()));
        java.security.PublicKey other = factory.generatePublic(
            new java.security.spec.ECPublicKeySpec(opposite, spec));
        try {
            OrbitP256.compactPublicKey(other);
            throw new AssertionError("Wrong Y accepted");
        } catch (java.security.InvalidKeyException expected) { /* expected */ }
        byte[] padded = new byte[32];
        assert java.util.Arrays.equals(padded, OrbitP256.compactPublicKey(
            OrbitP256.expandCompactPublicKey(padded)));
        // Test actual signatures, not just coordinate lengths.
        int accepted = 0, rejected = 0;
        for (int i = 0; i < 128; i++) {
            java.security.KeyPair sample = ec.generateKeyPair();
            java.security.interfaces.ECPublicKey pub =
                (java.security.interfaces.ECPublicKey) sample.getPublic();
            java.math.BigInteger p = ((java.security.spec.ECFieldFp)
                pub.getParams().getCurve().getField()).getP();
            boolean canonical = pub.getW().getAffineY().shiftLeft(1).compareTo(p) < 0;
            if (canonical) {
                byte[] encoded = OrbitP256.compactPublicKey(pub);
                assert encoded.length == 32;
                java.security.interfaces.ECPublicKey restored = OrbitP256.expandCompactPublicKey(encoded);
                assert pub.getW().equals(restored.getW());
                assert OrbitP256.localSignature(sample.getPrivate(), restored);
                accepted++;
            } else {
                try {
                    OrbitP256.compactPublicKey(pub);
                    throw new AssertionError("Changed public identity");
                } catch (java.security.InvalidKeyException expected) { rejected++; }
            }
        }
        assert accepted + rejected == 128;
        System.out.println("Compact P-256: verified=" + accepted + " unrepresentable=" + rejected);
        byte[] invalid = new byte[32];
        java.util.Arrays.fill(invalid, (byte)0xff);
        for (byte[] bad : new byte[][]{null, new byte[31], new byte[33], invalid}) {
            try {
                OrbitP256.expandCompactPublicKey(bad);
                throw new AssertionError("Bad compact key");
            } catch (java.security.InvalidKeyException expected) { /* expected */ }
        }
        ec.initialize(new ECGenParameterSpec("secp384r1"));
        assert !OrbitP256.compatible(ec.generateKeyPair().getPublic());
        assert !OrbitP256.compatible(null);
        assert OrbitP256.profile(2,2,256,7,5);
        assert !OrbitP256.profile(1,2,256,7,5);
        assert !OrbitP256.profile(2,2,384,7,5);
        assert !OrbitP256.profile(2,2,256,1,5);
        assert !OrbitP256.profile(2,2,256,7,0);
        System.out.println("Orbit local EC profile checks passed");
    }
}

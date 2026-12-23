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

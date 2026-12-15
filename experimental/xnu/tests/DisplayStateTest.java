// SPDX-License-Identifier: GPL-3.0-or-later
package com.asoft.ios;

import java.nio.file.*;

public final class DisplayStateTest {
    private static void require(boolean ok) {
        if (!ok) throw new AssertionError("incorrect display state");
    }
    public static void main(String[] args) throws Exception {
        require(XnuDisplayState.graphicsWarning(true,"5.10.0-android").isEmpty());
        require(XnuDisplayState.graphicsWarning(true,"6.6.77-android15-8").isEmpty());
        for (String release:new String[]{"5.9.33","4.19.1","","5.1x","5.100000","unknown",null})
            require(!XnuDisplayState.graphicsWarning(true,release).isEmpty());
        require(!XnuDisplayState.graphicsWarning(false,"6.1").isEmpty());
        Path file=Files.createTempFile("xnu-display",".txt");
        try {
            for (String s:new String[]{"1","1\n","01","0extra",""}) {
                Files.writeString(file,s);
                require(!XnuDisplayState.sleeping(file.toFile()));
            }
            Files.writeString(file,"0\n");
            require(XnuDisplayState.sleeping(file.toFile()));
            Files.writeString(file,"guest text gpu: 2D only: example");
            require(!XnuDisplayState.twoDimensional(file.toFile()));
            Files.writeString(file,"[  1.234] xnuhost I gpu: 2D only: test");
            require(XnuDisplayState.twoDimensional(file.toFile()));
            Files.writeString(file,"a".repeat(131072)+"xnuhost I gpu: 2D only:");
            require(!XnuDisplayState.twoDimensional(file.toFile()));
        } finally { Files.deleteIfExists(file); }
        require(!XnuDisplayState.sleeping(file.toFile()));
        require(!XnuDisplayState.twoDimensional(file.toFile()));
        System.out.println("PASS KGSL, kernel versions, sleep and wake, bounded 2D fallback detection");
    }
}

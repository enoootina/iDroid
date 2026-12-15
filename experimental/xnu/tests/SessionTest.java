// SPDX-License-Identifier: GPL-3.0-or-later
package com.asoft.ios;
import java.io.*;
import java.util.*;
import java.nio.file.*;

public final class SessionTest {
    interface Checked { void call() throws Exception; }
    static void fails(Checked call) throws Exception {
        try { call.call(); } catch (IOException|IllegalArgumentException expected) { return; }
        throw new AssertionError("unexpected acceptance");
    }
    static void require(boolean v) {
        if (!v) throw new AssertionError();
    }
    public static void main(String[] args) throws Exception {
        Path tmp=Files.createTempDirectory("netfix-modes");
        try {
            XnuSession x = new XnuSession(tmp.resolve("lib").toFile(),tmp.toFile());
            VmTools vm = new VmTools(tmp.toFile(),"/usr/bin/true",Map.of(),
                    name->{ throw new AssertionError("offline test accessed assets"); });
            vm.checkHelper();
            fails(()->new VmTools(tmp.toFile(),"/usr/bin/false",Map.of(),null).checkHelper());
            fails(()->new VmTools(tmp.toFile(),tmp.resolve("missing").toString(),Map.of(),null).checkHelper());
            require(!x.root.exists());
            System.out.println("PASS offline helper success, helper failure, missing helper, no guest files");
            Path other=tmp.resolve("root/notice");
            Files.createDirectories(other.getParent());
            Files.writeString(other,"iKernel");
            require(!XnuSetup.complete(x.root));
            fails(x::prepareSession);
            fails(x::check);
            fails(()->x.command(0));
            List<String> command = x.command(4096);
            require(command.contains("overlay") && !command.contains("takeover"));
            require(command.contains(XnuJobs.ORIGINAL) && !command.contains(XnuJobs.REQUEST));
            require(command.contains("wifi=user") && command.contains("input-socket=1"));
            require(!command.contains(other.getParent().toString()));
            require(x.image.mkdirs());
            List<String> files=new ArrayList<>();
            for(String key:HostedImage.REQUIRED_ROLES) {
                Files.writeString(new File(x.image,key).toPath(),"a");
                files.add("{\"role\":\""+key+"\",\"path\":\""+key+"\",\"size\":1}");
            }
            Files.writeString(new File(x.image,"manifest.json").toPath(),
                    "{\"format\":1,\"files\":["+String.join(",",files)+"]}");
            x.prepareSession();
            Path data = new File(x.data,"data.img").toPath();
            require(Files.size(data)==(32L<<30));
            try (RandomAccessFile f=new RandomAccessFile(data.toFile(),"rw")) { f.writeInt(918); }
            Path pid = new File(x.session,"xnuhost.pid").toPath();
            Files.writeString(pid,"1");
            fails(x::prepareSession);
            Files.writeString(pid,"unexpected");
            fails(x::prepareSession);
            Files.writeString(pid,"99999999");
            Path ready = new File(x.session,"ready").toPath();
            Files.writeString(ready,"ready");
            x.prepareSession();
            require(!Files.exists(pid) && !Files.exists(ready));
            try (RandomAccessFile f=new RandomAccessFile(data.toFile(),"r")) { require(f.readInt()==918); }
            Files.writeString(data,"preserve");
            fails(x::prepareSession);
            require(Files.readString(data).equals("preserve"));
            require(Files.readString(other).equals("iKernel"));
            System.out.println("PASS missing engine, overlay isolation, live/malformed/dead PID, restart, disk preservation");
        } finally { HostedSetupCore.deleteTree(tmp.toFile()); }
    }
}

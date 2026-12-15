// SPDX-License-Identifier: GPL-3.0-or-later
package com.asoft.ios;

import java.io.*;
import java.util.*;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.regex.*;

/** The setup VM has no network or access to the iKernel root. Images are never shell arguments. */
final class VmTools {
    interface Assets { InputStream open(String name) throws IOException; }
    interface Listener {
        void progress(int pct, String text);
        void line(String line);
    }
    static final class Disk {
        final String id;
        final File file;
        final boolean readOnly;
        Disk(String id, File file, String format, boolean ro) {
            if (!"raw".equals(format) || !id.matches("in|out|scratch|d0")) throw new IllegalArgumentException();
            this.id = id;
            this.file = file;
            readOnly = ro;
        }
    }
    static final class Result {
        int rc = -1;
        long outBytes = -1, seconds;
        final boolean nat = false;
        String failure() { return "Preparation VM returned " + rc; }
    }
    final File root;
    final String qemu;
    final Map<String,String> env;
    private final Assets assets;
    VmTools(File root, String qemu, Map<String,String> env, Assets assets) {
        this.root = root;
        this.qemu = qemu;
        this.env = new HashMap<>(env);
        this.assets = assets;
    }
    InputStream asset(String name) throws IOException { return assets.open(name); }
    // Load the packaged helper and its Android dependencies before downloading
    // any firmware. Probe only the executable, without a guest or any disks.
    void checkHelper() throws IOException, InterruptedException {
        ProcessBuilder b = new ProcessBuilder(qemu, "--version").directory(root)
            .redirectErrorStream(true).redirectOutput(new File(root, "helper-version.txt"));
        b.environment().clear();
        b.environment().putAll(env);
        Process p = b.start();
        try {
            if (!p.waitFor(15,TimeUnit.SECONDS)) throw new IOException("QEMU не ответил за 15 секунд");
            if (p.exitValue()!=0) throw new IOException("Не удалось запустить QEMU, код " + p.exitValue());
        } finally {
            if (p.isAlive()) p.destroyForcibly();
        }
    }
    void checkJob(File path) throws IOException {
        if (!path.getCanonicalPath().startsWith(root.getCanonicalPath() + "/"))
            throw new IOException("unexpected preparation directory");
    }
    private File install(String name) throws IOException {
        File f = new File(root, name);
        try (InputStream in = asset("helper/" + name + ".bin"); OutputStream out = new FileOutputStream(f)) {
            byte[] buf = new byte[131072];
            for (int n; (n = in.read(buf)) >= 0;) out.write(buf, 0, n);
        }
        return f;
    }
    private static final Pattern PROGRESS = Pattern.compile("ASOFT: progress (\\d+) (.*)");
    private static final Pattern DONE = Pattern.compile("ASOFT: done (-?\\d+)");
    private static final Pattern OUT = Pattern.compile("ASOFT: out (\\d+)");
    private void read(RandomAccessFile r, Listener l, Result res) throws IOException {
        for (;;) {
            long pos = r.getFilePointer();
            String line = r.readLine();
            if (line == null) return;
            if (r.getFilePointer() == r.length()) {
                r.seek(r.length()-1);
                if (r.read() != '\n') { r.seek(pos); return; }
            }
            int off = line.indexOf("ASOFT: ");
            if (off < 0) continue;
            line = line.substring(off).trim();
            Matcher m = PROGRESS.matcher(line);
            if (m.matches()) l.progress(Integer.parseInt(m.group(1)), m.group(2));
            else if ((m = DONE.matcher(line)).matches()) res.rc = Integer.parseInt(m.group(1));
            else if ((m = OUT.matcher(line)).matches()) res.outBytes = Long.parseLong(m.group(1));
            else l.line(line);
        }
    }
    Result run(List<Disk> disks, int cpus, File job, Listener listener, BooleanSupplier cancel) throws IOException {
        checkJob(job);
        File serial = new File(job, "serial.txt");
        if (!serial.createNewFile()) throw new IOException("stale VM output");
        File image = install("Image.gz");
        File init = install("initrd.gz");
        List<String> args = new ArrayList<>(Arrays.asList(qemu, "-M", "virt,gic-version=3", "-cpu", "cortex-a76",
            "-smp", Integer.toString(cpus), "-m", "3072M", "-accel", "tcg,thread=multi,tb-size=192",
            "-kernel", image.getPath(), "-initrd", init.getPath(), "-append", "console=ttyAMA0 loglevel=4 asoft.job=run",
            "-display", "none", "-monitor", "none", "-parallel", "none", "-no-reboot", "-nic", "none",
            "-serial", "file:" + serial.getPath()));
        for (Disk d : disks) {
            args.add("-drive");
            args.add("file=" + d.file.getPath().replace(",", ",,") + ",format=raw,if=none,id=" + d.id
                + (d.readOnly ? ",readonly=on" : ",cache=writeback"));
            args.add("-device");
            args.add("virtio-blk-device,drive=" + d.id + ",serial=" + d.id);
        }
        ProcessBuilder b = new ProcessBuilder(args).directory(job).redirectErrorStream(true)
            .redirectOutput(new File(root, "helper.log"));
        b.environment().clear();
        b.environment().putAll(env);
        Result result = new Result();
        if (cancel.getAsBoolean()) throw new InterruptedIOException();
        long t0 = System.nanoTime();
        Process p = b.start();
        try (RandomAccessFile r = new RandomAccessFile(serial, "r")) {
            while (true) {
                if (cancel.getAsBoolean()) throw new InterruptedIOException();
                if (System.nanoTime() - t0 > TimeUnit.MINUTES.toNanos(45)) throw new IOException("VM timeout");
                boolean done = p.waitFor(750, TimeUnit.MILLISECONDS);
                read(r, listener, result);
                if (done) break;
            }
            if (p.exitValue() != 0) throw new IOException("VM exit " + p.exitValue());
            result.seconds = TimeUnit.NANOSECONDS.toSeconds(System.nanoTime() - t0);
            if (result.outBytes > new File(job, "out.raw").length()) throw new IOException("invalid VM result size");
            return result;
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new InterruptedIOException();
        } finally {
            if (p.isAlive()) {
                p.destroyForcibly();
                try { p.waitFor(5, TimeUnit.SECONDS); } catch (InterruptedException ex) { Thread.currentThread().interrupt(); }
            }
            image.delete();
            init.delete();
        }
    }
}

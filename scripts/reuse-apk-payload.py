#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Fail-closed reuse of the previous signed NetFix APK's unchanged payload."""
import argparse
import hashlib
import pathlib
import re
import subprocess
import zipfile

# Everything not explicitly audited here requires a full macOS build. In
# particular guest bundle/driver sources, shared wire protocol and the pinned
# dependency revisions must stay byte-for-byte identical to the base.
# GPU host, runtime, shader compiler and fwprep are rebuilt.
ALLOWED_CHANGES = {
    ".github/workflows/apk.yml",
    ".github/workflows/test.yml",
    "app/jni/display.c",
    "app/src/dev/idroid/panel/DisplayLink.java",
    "app/src/dev/idroid/panel/LogShare.java",
    "app/src/dev/idroid/panel/IdleCpuSample.java",
    "app/src/dev/idroid/panel/IdleDiagnostics.java",
    "app/src/dev/idroid/panel/PanelView.java",
    "docs/netfix-stability-bundle.md",
    "docs/netfix-auth-dependencies.md",
    "kernel/bsd.cpp",
    "kernel/bsd_sysctl.cpp",
    "kernel/ipc.cpp",
    "kernel/display_address.h",
    "kernel/memory_pressure_policy.h",
    "kernel/proc.cpp",
    "kernel/proc.h",
    "scripts/build-apk.sh",
    "scripts/build-guest.sh",
    "scripts/netfix-cloud-smoke.py",
    "scripts/reuse-apk-payload.py",
    "tests/guest/netfix_smoke.m",
    "tests/host/IdleCpuSampleTest.java",
    "tests/host/msgtest.cpp",
    "tools/fwprep/launchd.go",
    "tools/fwprep/launchd_test.go",
    "tools/fwprep/data.go",
    "tests/host/display_address_test.c",
    "tests/host/stability_policy_test.cpp",
    "tools/display-relay.c",
    "kernel/bsd_net.cpp",
    "tests/abi/necp.c",
    "tests/abi/expected/necp.txt",
    "kernel/iosurface_layout.h",
    "kernel/iosurface.cpp",
    "tests/host/iosurface_layout_test.cpp",
    "app/src/dev/idroid/panel/AudioLink.java",
    "app/src/dev/idroid/panel/HapticLink.java",
    "app/src/dev/idroid/panel/MainActivity.java",
    "kernel/ipc.h",
    "app/src/dev/idroid/panel/NetworkLink.java",
    # These are rebuilt in the Android panel and ikernel, or host-only.
    # No guest binary, firmware job or guest-facing protocol has changed.
    "app/src/dev/idroid/panel/LinkQuality.java",
    "kernel/network_link.h",
    "kernel/open_lock.h",
    "tests/host/open_lock_test.cpp",
    "tools/fwprep/netfix_hsa_test.go",
    "tests/host/LinkQualityTest.java",
    "tests/host/network_link_test.cpp",
    "docs/architecture.md",
    ".github/workflows/netfix-android-link.yml",
    "app/src/dev/idroid/panel/Gpu.java",
    "kernel/bsd_if.cpp",
    "kernel/signals.cpp",
    "docs/netfix-stability-round3.md",
    "docs/netfix-stability-round4.md",
    "app/src/dev/idroid/panel/GuestFiles.java",
    "tools/fwprep/poster_recovery.go",
    "tools/fwprep/poster_recovery_test.go",
    "gpu/host/frame_hint.hpp",
    "tests/host/frame_hint_threads_test.cpp",
    "kernel/commpage.cpp",
    "kernel/commpage.h",
    "kernel/signals.h",
    "kernel/trap.cpp",
    "kernel/quiescent.h",
    "tests/host/commpagetest.cpp",
    "tests/guest/once.c",
    "scripts/test-guest.sh",
    "kernel/vm.cpp",
    "kernel/vm.h",
    "kernel/mig.cpp",
    "tests/guest/bootfixes.c",
    "tests/guest/network.c",
    "tests/host/socktest.cpp",
    "docs/netfix-stability-round5.md",
    "CMakeLists.txt",
    "kernel/threads.cpp",
    "kernel/kevent.cpp",
    "kernel/kevent.h",
    "kernel/bsd_aio.cpp",
    "kernel/bsd_aio.h",
    "tests/guest/aio.c",
    "kernel/auth_trace.h",
    "kernel/auth_lookup.h",
    "kernel/trap.h",
    "tests/host/auth_trace_test.cpp",
    "tests/host/netfix_smoke_report_test.py",
    "tests/guest/portsets.c",
    "tests/guest/settid.c",
    "docs/netfix-stability-round6.md",
    "docs/netfix-stability-round7.md",
    "docs/netfix-stability-round8.md",
    "docs/netfix-stability-round9.md",
    "docs/netfix-stability-round10.md",
    "kernel/mach.cpp",
    "app/src/dev/idroid/panel/FlingPolicy.java",
    "tests/host/FlingPolicyTest.java",
    "kernel/tcp_darwin_info.h",
    "gpu/patches/metal2vulkan/0037-Own-inputs-use-two-subpasses-for-single-colour-passe.patch",
    "gpu/patches/metal2vulkan/0038-An-unsigned-integer-narrower-than-its-container-conv.patch",
    "gpu/patches/metal2vulkan/0039-A-threadgroup-past-the-device-s-limit-runs-where-its.patch",
    "gpu/patches/metal2vulkan/0040-runtime-log-device-capabilities-on-M2V_DUMP_SPIRV.patch",
    "gpu/patches/metal2vulkan/0041-storageBuffer8BitAccess-leaves-the-floor-Adreno-6xx-.patch",
    "gpu/patches/metal2vulkan/0042-YCbCr-integer-conversion-subtracts-positive-green-we.patch",
    "gpu/patches/metal2vulkan/0043-Runtime-sample-render-and-compute-GPU-intervals-at-r.patch",
    "gpu/patches/metal2vulkan/0044-Runtime-omit-final-stores-of-memoryless-colour-scrat.patch",
    "gpu/patches/reims-vgpu/0021-Track-copied-buffer-uses-in-runs-of-sync-chunks.patch",
    "gpu/patches/reims-vgpu/0022-rt-YCBCR10_420_2P-505-over-a-surface-s-two-planes.patch",
}
REBUILT = {
    "lib/arm64-v8a/libikernel.so",
    "lib/arm64-v8a/libidroidpanel.so",
    "lib/arm64-v8a/libidroidrelay.so",
    "lib/arm64-v8a/libfwprep.so",
    "lib/arm64-v8a/libgpuhost.so",
    "lib/arm64-v8a/libreims_vgpu.so",
    "lib/arm64-v8a/libreims_vgpu_compile.so",
}
REQUIRED = {
    "lib/arm64-v8a/libvulkan_freedreno.so",
    "assets/camera/ISP.mediacapture",
    "assets/audio/iDroidAudio.driver/iDroidAudio",
    "assets/daemons/idroid-installd",
    "assets/daemons/idroid-dns",
    "assets/LICENSE",
    "assets/NOTICES.txt",
}


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def check_tree(base, head):
    raw = subprocess.check_output(["git", "diff", "--name-only", "-z", base, head, "--"])
    changed = {x.decode("utf-8") for x in raw.split(b"\0") if x}
    require(not changed - ALLOWED_CHANGES,
            "Full build required for: " + ", ".join(sorted(changed - ALLOWED_CHANGES)))
    # The explicitly allowed GPU patches must remain host-only. Their upstream
    # pins and old patch series are unchanged, and the original guest bundles
    # are reused. Do not silently package a new guest ABI with old Mach-O code.
    for name in sorted(p for p in changed if p.startswith("gpu/patches/")):
        raw = subprocess.check_output(["git", "show", head + ":" + name], text=True)
        diff = [line for line in raw.splitlines() if line.startswith("diff --git ")]
        require(bool(diff), "Empty GPU patch: " + name)
        require(all(line.startswith(("diff --git a/crates/", "diff --git a/scripts/regen-device-profiles/"))
                    and " b/guest/" not in line for line in diff),
                "Guest or unknown GPU change requires full build: " + name)
    print("Source compatibility PASS")


def entries(z):
    infos = z.infolist()
    result = {x.filename: x for x in infos}
    require(len(result) == len(infos), "Duplicate ZIP entries")
    for name in result:
        p = pathlib.PurePosixPath(name)
        require(not p.is_absolute() and ".." not in p.parts and "\\" not in name,
                "Invalid ZIP path: " + name)
    return result


def payload(infos):
    names = {name for name, info in infos.items()
             if not info.is_dir()
             and (name.startswith("assets/") or name.startswith("lib/arm64-v8a/"))
             and name not in REBUILT}
    require(REQUIRED <= names, "Missing baseline payload: " + ", ".join(sorted(REQUIRED - names)))
    for prefix in ("assets/gpu/", "assets/gpu-watch/", "assets/gpu-mac/"):
        require(any(name.startswith(prefix) for name in names), "Missing bundle: " + prefix)
    return names


def copy_payload(old_path, new_path):
    with zipfile.ZipFile(old_path) as old, zipfile.ZipFile(new_path, "a") as new:
        src, dst = entries(old), entries(new)
        require(REBUILT <= dst.keys(), "Current native components not compiled")
        names = payload(src)
        require(not names & dst.keys(), "Payload would overwrite rebuilt entries")
        for name in sorted(names):
            new.writestr(src[name], old.read(name))
        print("Copied", len(names), "unchanged payload entries")


def digest(z, name):
    return hashlib.sha256(z.read(name)).digest()


def signer(path):
    text = path.read_text()
    out = re.findall(r"^Signer #\d+ certificate SHA-256 digest:\s*([0-9a-fA-F:]+)\s*$",
                     text, re.MULTILINE)
    require(len(out) == 1, "Expected exactly one verified signer")
    return out[0].lower().replace(":", "")


def version(path):
    match = re.search(r"^package: name='dev\.enoootina\.netfix\.next' versionCode='(\d+)'",
                      path.read_text(), re.MULTILINE)
    require(match is not None, "Unexpected application identity or version")
    return int(match.group(1))


def verify(old_path, new_path, temp):
    temp = pathlib.Path(temp)
    require(signer(temp / "base-certs.txt") == signer(temp / "new-certs.txt"),
            "Signing certificate changed; refusing update")
    require(version(temp / "new-badging.txt") > version(temp / "base-badging.txt"),
            "Candidate versionCode must increase")
    with zipfile.ZipFile(old_path) as old, zipfile.ZipFile(new_path) as new:
        src, dst = entries(old), entries(new)
        names = payload(src)
        require(payload(dst) == names, "Reused payload entry set changed")
        require(REBUILT <= dst.keys(), "Missing rebuilt components")
        for name in sorted(names):
            require(digest(old, name) == digest(new, name), "Reused bytes changed: " + name)
        for name in sorted(REBUILT | {"classes.dex"}):
            require(name in src and name in dst and digest(old, name) != digest(new, name),
                    "Expected rebuilt bytes: " + name)
    print("APK payload, signer, version and rebuilt components PASS")


def main():
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--check-tree", nargs=2)
    group.add_argument("--copy", nargs=2)
    group.add_argument("--verify", nargs=3)
    args = parser.parse_args()
    if args.check_tree:
        check_tree(*args.check_tree)
    elif args.copy:
        copy_payload(*args.copy)
    else:
        verify(*args.verify)


if __name__ == "__main__":
    main()

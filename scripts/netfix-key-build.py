#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build a standalone test via LLVM's iOS target using just public API names.

The local text-based link descriptions communicate the library names and
imports to LLD. No Apple SDK, framework implementation or firmware files are
used on the build host. The symbols resolve in the booted guest only.
"""

from pathlib import Path
import struct
import subprocess
import tempfile


LIBRARIES = {
    "/usr/lib/libSystem.B.dylib":
        "access sleep puts printf fflush mkstemp open close read write lseek unlink __error dlopen dlsym "
        "mach_task_self_ task_get_special_port mach_port_deallocate "
        "memcpy memset __stack_chk_guard __stack_chk_fail dyld_stub_binder",
    "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation":
        "kCFBooleanFalse kCFErrorDomainOSStatus kCFTypeDictionaryKeyCallBacks kCFTypeDictionaryValueCallBacks "
        "CFDictionaryCreate CFDictionaryGetValue CFNumberCreate CFDataCreate CFErrorGetDomain CFErrorGetCode "
        "CFEqual CFRelease CFGetTypeID CFErrorGetTypeID CFErrorCopyUserInfo kCFErrorUnderlyingErrorKey "
        "kCFErrorDomainPOSIX kCFErrorDomainMach kCFErrorDomainCocoa CFStringCreateWithCString",
    "/System/Library/Frameworks/Security.framework/Security":
        "kSecAttrIsPermanent kSecAttrKeyType kSecAttrKeyTypeECSECPrimeRandom kSecAttrKeySizeInBits "
        "kSecPrivateKeyAttrs kSecPublicKeyAttrs kSecAttrAccessibleWhenUnlockedThisDeviceOnly "
        "kSecAttrAccessControl kSecAttrTokenID kSecAttrTokenIDSecureEnclave kSecKeyAlgorithmECDSASignatureMessageX962SHA256 "
        "SecAccessControlCreateWithFlags SecKeyCreateRandomKey SecKeyCopyAttributes SecKeyCopyPublicKey "
        "SecKeyCreateSignature SecKeyVerifySignature",
}


def main():
    out = Path("build/netfix_key_probe")
    out.parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as t:
        obj = Path(t) / "probe.o"
        subprocess.run(["clang-18", "-target", "arm64-apple-ios26.0", "-std=c17", "-ffreestanding",
                        "-fno-builtin", "-Wall", "-Wextra", "-Werror", "-O1", "-c",
                        "tests/probes/netfix_key_probe.c", "-o", str(obj)], check=True)
        stubs = []
        for i, (name, names) in enumerate(LIBRARIES.items()):
            stub = Path(t) / f"imports{i}.tbd"
            symbols = ", ".join(("_" if s != "dyld_stub_binder" else "") + s for s in names.split())
            stub.write_text(f"""--- !tapi-tbd
tbd-version: 4
targets: [ arm64-ios ]
install-name: '{name}'
exports:
  - targets: [ arm64-ios ]
    symbols: [ {symbols} ]
...
""")
            stubs.append(str(stub))
        subprocess.run(["ld64.lld-18", "-arch", "arm64", "-platform_version", "ios", "26.0", "26.0",
                        "-pie", "-adhoc_codesign", "-fixup_chains", "-o", str(out), str(obj), *stubs], check=True)

    data = out.read_bytes()
    magic, cpu, subtype, kind, ncmds, cmdsize, flags, _ = struct.unpack_from("<8I", data)
    if (magic, cpu, subtype, kind) != (0xfeedfacf, 0x100000c, 0, 2) or not flags & 0x200000:
        raise SystemExit("Expected thin ARM64 PIE")
    imports, signed, ios, offset = set(), False, False, 32
    for _ in range(ncmds):
        tag, size = struct.unpack_from("<II", data, offset)
        if size < 8 or offset + size > 32 + cmdsize:
            raise SystemExit("Unexpected Mach-O command")
        if tag == 0x0c:
            pos = struct.unpack_from("<I", data, offset + 8)[0]
            imports.add(data[offset+pos:offset+size].split(b"\0", 1)[0].decode("ascii"))
        if tag == 0x1d:
            pos, length = struct.unpack_from("<II", data, offset + 8)
            signed = length > 16 and pos + length <= len(data) and data[pos:pos+4] == b"\xfa\xde\x0c\xc0"
        if tag == 0x32:
            ios = struct.unpack_from("<I", data, offset + 8)[0] == 2
        offset += size
    if offset != 32 + cmdsize or imports != set(LIBRARIES) or not signed or not ios:
        raise SystemExit("Missing signature container, iOS platform or expected system libraries")
    print("NETFIX_KEY BUILD arch=arm64 platform=ios imports=3 signature_container=present")


if __name__ == "__main__":
    main()

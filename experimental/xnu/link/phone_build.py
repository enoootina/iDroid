# SPDX-License-Identifier: GPL-3.0-or-later
"""Build a phone kit using the upstream ASoftware packaging model.

Based on alpersamur3/asoft-hosted 1fdda34 kernel/build-record/0091/x18-link.sh
and kernel/build-record/sms/relink-dev.sh. The development kernel includes a
non-distributable library. Never package it. The phone uses the original
provider from the owner's IPSW, exactly as ASoftware's kit requires.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import shutil

engine = Path("build/engine").resolve()
tree = engine / "out/kernel-hosted-netfix/unixnu/oneios/ios-27.0.1-24A446/oneios_hosted/tree"
objects = tree / "build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837"
tools = engine / "out/toolchain/unixnu"
work = objects / "phone"
work.mkdir()
out = Path("build/phone").resolve()
out.mkdir()
env = dict(os.environ, UNIXNU_TOOLCHAIN=str(tools), UNIXNU_XNU_ARCH="arm64e",
           ONEIOS_IOS_VERSION="27.0", CROSS_CLANG=str(tools/"llvm/bin/clang"),
           PATH=str(tools/"hostbin")+":"+os.environ["PATH"], RC_ProjectSourceVersion="12377.121.6")
for key in ("CPPFLAGS","LDFLAGS"):
    env.pop(key,None)


def run(args, cwd=objects):
    subprocess.run(args,cwd=cwd,check=True,env=env)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def seal(path):
    run(["python3","scripts/seal-source-crypto-kernel.py",path],tree)


# Use the release input provided by upstream unmodified. Keep the two links
# separate and require the linker map to identify which objects were included.
source = engine/"kernel/stub/corecrypto_stub.c"
loader = work/"phone.o"
run([tools/"CommandLineTools/usr/bin/clang","-arch","arm64e","-mkernel","-ffreestanding",
     "-O2","-c",source,"-o",loader])
stem = "mach.development.bcm2837"
# XNU make records can have NUL padding. Match the upstream shell's
# command substitution, with explicit argv rather than executing the record.
def words(path):
    return path.read_bytes().replace(b"\0", b"").decode("utf-8").split()


archives = words(objects/(stem+".link")/(stem+".linkarchives"))
flags = words(objects/".LDFLAGS")
private = str(tree/"build/corecrypto-2023/libcorecrypto_kernel_noasm-namespaced.a")
if archives.count(private) != 1 or any("corecrypto-2023" in t for t in flags):
    raise ValueError("unexpected upstream library layout")
archives[archives.index(private)] = str(loader)
linkmap = work/"link.map"
raw = work/"new.noctf"
run([*flags[:-1],"-filelist","link.filelist","lastkerneldataconst.o","lastkernelconstructor.o",
     "nonlto.o","version.o","-Wl,-map,"+str(linkmap),"-o",raw,flags[-1],*archives])
record = linkmap.read_text(errors="replace")
if (str(loader) not in record or "liboneiosnet.a" not in record or
        "corecrypto-2023" in record or "libcorecrypto_kernel" in record):
    raise ValueError("link provenance check failed")
seal(raw)
image = out/"xnu.macho"
shutil.copyfile(raw,image)
run([os.environ["ONEIOS_TOOL"],"kernel","hosted-fixup",image])
seal(image)
if digest(image) == digest(engine/"out/kernel/current-hosted-netfix/xnu.macho"):
    raise ValueError("refusing the development image")
if b"en0 link quality" not in image.read_bytes():
    raise ValueError("missing network driver")
print("PASS phone kernel, hosted networking present, excluded development-only library",digest(image))
notices = out/"notices"
notices.mkdir()
for name, path in (("NOTICE.kernel",engine/"kernel/NOTICE.kernel"),
                   ("APPLE_LICENSE",tree/".cache/xnu-work/APPLE_LICENSE"),
                   ("LICENSE.hosted",engine/"LICENSE"),
                   ("LICENSE.OneiOS",engine/"LICENSE.OneiOS"),
                   ("LICENSES.md",engine/"LICENSES.md")):
    shutil.copyfile(path,notices/name)
pins = {"base":"https://github.com/alpersamur3/asoft-hosted/tree/1fdda34971a6e85e234e20c5048365165d9d9fed",
        "xnu":"https://github.com/apple-oss-distributions/xnu/tree/ac9718fb1af618d5ce8678d0dc6e8a58f252216f",
        "changes":"https://github.com/enoootina/iDroid/tree/"+os.environ["GITHUB_SHA"]+"/experimental/xnu/link",
        "date":subprocess.check_output(["git","show","-s","--format=%cs","HEAD"],text=True).strip(),
        "xnu.macho":digest(image),"OneiOSWifi.cpp":digest(engine/"kernel/hosted-patches/net/OneiOSWifi.cpp"),
        "phone_source":digest(source),"map_sha256":digest(linkmap),"patches":{},"sources":{}}
for path in sorted((engine/"kernel").rglob("*.patch")):
    if "target" not in path.parts:
        pins["patches"][str(path.relative_to(engine))] = digest(path)
for directory in (engine/"external").iterdir():
    if (directory/".git").exists():
        pins["sources"][directory.name] = subprocess.check_output(["git","-C",directory,"rev-parse","HEAD"],text=True).strip()
(notices/"xnu.macho.build.json").write_text(json.dumps(pins,indent=2)+"\n")

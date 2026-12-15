# SPDX-License-Identifier: GPL-3.0-or-later
"""Build a test collection with the upstream recipe, leaving the APK pins intact.

Verify all kit inputs, the IPSW member and the reference run first. Never
publish XNU, Apple files, the collection, or any of the temporary input tree.
"""
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import time
import zipfile

SOURCE = "https://raw.githubusercontent.com/alpersamur3/asoft-ios-android/c6d9f02de10e47fccddaf26c2d2969dfe38102f5/setup/"
PLAN = "57aa524a3941d841017a36c30c515f95e09f7ce73b5c54b1db39e2fc2aa36e97"
JOB = "6e09cf1a1f678b9ca8581a27a916b389244dfc1233ecc013ade9438f9bda264a"


def verified(data, sha, size=None):
    if (size is not None and len(data) != size) or hashlib.sha256(data).hexdigest() != sha:
        raise ValueError("unexpected build input or reference output")
    return data


def download(url, sha, size=None):
    data = subprocess.check_output(["curl","-fLsS","--proto","=https","--max-time","180",
                                    "--retry","3","--max-filesize",str(size or 1048576),url])
    return verified(data, sha, size)


class MemberSource(io.RawIOBase):
    """Read the ZIP index and the public kernelcache member, never the entire IPSW."""
    def __init__(self, src):
        self.size = src["bytes"]
        self.url = src["url"]
        self.pos = 0

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=0):
        pos = (0,self.pos,self.size)[whence]+offset
        if not 0 <= pos <= self.size:
            raise OSError("out-of-range seek")
        self.pos = pos
        return pos

    def read(self, n=-1):
        stop = self.size if n < 0 else min(self.pos+n,self.size)
        if stop == self.pos:
            return b""
        if stop-self.pos > 32*1024*1024:
            raise ValueError("unexpected member size")
        window = f"{self.pos}-{stop-1}"
        request = urllib.request.Request(self.url,headers={"Range":"bytes="+window,"Accept-Encoding":"identity"})
        for trial in range(3):
            try:
                data = self._fetch(request,window,stop)
                break
            except OSError:
                if trial == 2:
                    raise
                time.sleep(2**trial)
        self.pos = stop
        return data

    def _fetch(self, request, window, stop):
        with urllib.request.urlopen(request,timeout=110) as response:
            if response.status != 206 or response.headers.get("Content-Range") != f"bytes {window}/{self.size}":
                raise OSError("the IPSW server did not return the requested interval")
            data = response.read(stop-self.pos+1)
        if len(data) != stop-self.pos:
            raise OSError("truncated member")
        return data


def inputs(root, plan):
    kit = plan["kernelKit"]
    source = plan["source"]
    member = next(m for m in source["members"] if m["role"] == "kernelcache")
    with zipfile.ZipFile(MemberSource(source)) as z:
        info = z.getinfo(kit["kernelcache"]["member"])
        if info.file_size != member["bytes"] or info.compress_size != member["zipBytes"]:
            raise ValueError("wrong kernelcache entry")
        cache = z.read(info)
        if hashlib.sha384(cache).hexdigest() != member["sha384"]:
            raise ValueError("wrong kernelcache digest")
        (root/"inputs").mkdir()
        (root/"inputs/kernelcache.im4p").write_bytes(cache)
    data = download(kit["url"],kit["sha256"],kit["size"])
    with tarfile.open(fileobj=io.BytesIO(data),mode="r:") as archive:
        for f in kit["files"]:
            path = root/"kit"/f["path"]
            entry = next(i for i in archive if Path(i.name)==Path(f["path"]))
            if not entry.isfile() or entry.size != f["size"] or not path.resolve().is_relative_to(root/"kit"):
                raise ValueError("unexpected kit entry")
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_bytes(verified(archive.extractfile(entry).read(),f["sha256"],f["size"]))


def run(root, plan, test):
    sums = []
    for f in plan["kernelKit"]["files"]:
        path = root/"kit"/f["path"]
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        sums.append(digest+"  "+f["path"]+"\n")
    (root/"kit.sums").write_text("".join(sums))
    print("New kernel" if test else "Control kernel",flush=True)
    subprocess.run(["bash","recipe.sh"],cwd=root,check=True)
    out = root/"kwork"
    for label, name in (("hashes","kernel.kc.hashes"),("kernel","kernel.kc"),("summary","kernel.kc.binds.summary")):
        ref = plan["kernelKit"]["result"][label]
        if not test or label == "summary":
            verified((out/name).read_bytes(),ref["sha256"],ref["size"])
    print("PASS audited collection" if test else "PASS reference pins",flush=True)


def main(binary):
    plan = json.loads(download(SOURCE+"hosted27.json",PLAN))
    job = download(SOURCE+"phone/jobs/hosted27-kernel.sh",JOB).decode()
    job = job.replace("{BUILD}",plan["build"]).replace("{KERNELCACHE_SHA256}",plan["kernelKit"]["kernelcache"]["decodedSha256"])
    with tempfile.TemporaryDirectory() as work:
        root = Path(work).resolve()
        inputs(root,plan)
        # Reuse the host build of the same upstream tool instead of the kit's
        # arm64 executable. Use the original job for both tests, including audit.
        shutil.copy2(Path(os.environ["ONEIOS_TOOL"]).resolve(),root/"kit/bin/oneios-tool")
        (root/"recipe.sh").write_text('A="$PWD"\nprogress() { printf "phase %s\\n" "$1"; }\n'+job)
        run(root,plan,False)
        if binary is None:
            return
        shutil.copy2(binary,root/"kit/kernel/xnu.macho")
        run(root,plan,True)
        if binary.parent.name == "phone":
            from phone_kit import build
            build(binary.parent,plan,root/"kwork")
        # Keep just the two audited files on this runner for the local boot
        # test. Cleanup removes them even if a later phase fails.
        target = Path("build/audited")
        target.mkdir(exist_ok=False)
        for name in ("kernel.kc","kernel.kc.hashes"):
            shutil.copyfile(root/"kwork"/name,target/name)


if __name__ == "__main__":
    main(None if sys.argv[1] == "--reference" else Path(sys.argv[1]).resolve())

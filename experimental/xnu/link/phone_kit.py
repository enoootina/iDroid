# SPDX-License-Identifier: GPL-3.0-or-later
"""Stage a phone kit of the audited source build. Never add a KC or firmware."""
from pathlib import Path
import hashlib
import io
import json
import shutil
import sys
import tarfile
from audit import PLAN, verified, download


def pin(path):
    return {"size":path.stat().st_size,"sha256":hashlib.sha256(path.read_bytes()).hexdigest()}


def build(phone, plan, work):
    image = phone/"xnu.macho"
    record = json.loads((phone/"notices/xnu.macho.build.json").read_text())
    if pin(image)["sha256"] != record["xnu.macho"]:
        raise ValueError("the audited source build changed")
    kit = plan["kernelKit"]
    data = download(kit["url"],kit["sha256"],kit["size"])
    path = phone/"netfix-phone.tar"
    with tarfile.open(fileobj=io.BytesIO(data),mode="r:") as origin, \
            tarfile.open(path,mode="w:",format=tarfile.USTAR_FORMAT) as out:
        for f in kit["files"]:
            item = next(i for i in origin if Path(i.name)==Path(f["path"]))
            if not item.isfile() or Path(item.name).is_absolute() or ".." in Path(item.name).parts:
                raise ValueError("invalid source entry")
            payload = verified(origin.extractfile(item).read(),f["sha256"],f["size"])
            if f["path"] == "kernel/xnu.macho":
                payload = image.read_bytes()
                f.update(pin(image))
            entry = tarfile.TarInfo(f["path"])
            entry.mode = item.mode & 0o755
            entry.size = len(payload)
            out.addfile(entry,io.BytesIO(payload))
    kit.update(pin(path))
    # HostedKit always opens the asset stream. Do not fetch a different
    # revision if a future adapter loses this override.
    kit["url"] = "https://local.invalid/netfix-phone.tar"
    for label, name in (("hashes","kernel.kc.hashes"),("kernel","kernel.kc"),("summary","kernel.kc.binds.summary")):
        kit["result"][label] = pin(work/name)
    (phone/"hosted27.json").write_text(json.dumps(plan,separators=(",",":"))+"\n")


def stage(phone, out):
    setup = out/"assets/setup"
    verified((setup/"hosted27.json").read_bytes(),PLAN)
    for name in ("hosted27.json","netfix-phone.tar"):
        shutil.copyfile(phone/name,setup/name)
    plan = json.loads((setup/"hosted27.json").read_text())
    kit = plan["kernelKit"]
    verified((setup/"netfix-phone.tar").read_bytes(),kit["sha256"],kit["size"])
    shutil.copytree(phone/"notices",out/"assets/xnulicenses",dirs_exist_ok=True)
    file = out/"src/XnuSetup.java"
    anchor = "        e.kernelJob = "
    source = file.read_text()
    if source.count(anchor) != 1:
        raise ValueError("setup adapter changed")
    file.write_text(source.replace(anchor,
        '        e.kernelKitStream = () -> vm.asset("setup/netfix-phone.tar");\n'+anchor))


if __name__ == "__main__":
    stage(Path(sys.argv[1]),Path(sys.argv[2]))

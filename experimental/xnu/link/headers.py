# SPDX-License-Identifier: GPL-3.0-or-later
"""Supply UniXNU's index of public headers from pinned Git trees.

No GitHub API queries or credentials. UniXNU still verifies the blob hash
of each header it downloads. Index and source remain in the temporary tree.
"""
from pathlib import Path
import json
import subprocess
import tempfile

repo = "apple-oss-distributions/xnu"
cache = Path("out/kernel-hosted-netfix/unixnu/oneios/ios-27.0.1-24A446/oneios_hosted/tree/.cache/sources")
cache.mkdir(exist_ok=True, parents=True)
# Source tags in the ASoftware OS profile and UniXNU feeds.toml.
pins = {
    "12377.121.6": "ac9718fb1af618d5ce8678d0dc6e8a58f252216f",
    "10063.121.3": "2c2f96dc2b9a4408a43d3150ae9c105355ca3daa",
    "8796.101.5": "aca3beaa3dfbd42498b42c5e5ce20a938e6554e5",
}
with tempfile.TemporaryDirectory() as work:
    def git(*args):
        return subprocess.check_output(["git","-C",work,*args], text=True)
    git("init","-q")
    git("remote","add","origin",f"https://github.com/{repo}.git")
    for version, sha in pins.items():
        git("fetch","-q","--depth=1","--filter=blob:none","origin",sha)
        if git("rev-parse","FETCH_HEAD").strip() != sha:
            raise ValueError("unexpected source revision")
        entries = {"trustcache":"EXTERNAL_HEADERS/TrustCache"} if version.startswith("8796") else {
            "driverkit":"iokit/DriverKit", "driverkit-crypto":"iokit/DriverKit/crypto"}
        for label, folder in entries.items():
            items = []
            for line in git("ls-tree",sha,folder+"/").splitlines():
                meta, path = line.split("\t")
                mode, kind, oid = meta.split()
                if kind == "blob" and mode == "100644" and path.endswith(".h"):
                    items.append(dict(name=Path(path).name, type="file", sha=oid,
                                      download_url=f"https://raw.githubusercontent.com/{repo}/{sha}/{path}"))
            if not items:
                raise ValueError("no header entries for "+folder+" in "+version)
            (cache/f"xnu-{label}-{version}.json").write_text(json.dumps(items))
            print("headers",label,version,len(items))

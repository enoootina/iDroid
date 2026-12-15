# SPDX-License-Identifier: GPL-3.0-or-later
"""Boot the APK's iKernel and the two APK guest utilities in a fresh disposable root."""
from pathlib import Path
import importlib.util
import shutil
import subprocess
import sys
import tempfile
import time
from zipfile import ZipFile

helpers = Path("harness/scripts").resolve()
sys.path.insert(0, str(helpers))
import netfix_settings_ui as ui

spec = importlib.util.spec_from_file_location('boot', helpers / 'netfix-runtime-probe.py')
boot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(boot)
work = Path("build/ikernel").resolve()
root = work / "root"
kernel = work / "ikernel"
if not (root/"sbin/launchd").is_file() or root.resolve()!=root:
    raise RuntimeError("fresh root required")
with ZipFile("NetFix-XNU.apk") as apk:
    for member, target in [("lib/arm64-v8a/libikernel.so", kernel),
                           ("assets/daemons/idroid-dns", root/"usr/libexec/idroid-dns"),
                           ("assets/daemons/idroid-installd", root/"usr/libexec/idroid-installd")]:
        if target.resolve()!=target:
            raise RuntimeError("unexpected link")
        with apk.open(member) as src, target.open("wb") as out:
            shutil.copyfileobj(src,out)
        target.chmod(0o755)
subprocess.run(["build/host/fwprep","job","-root",str(root)],check=True,env=boot.child_environment(),
               stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
home = root/"private/var/idroid/home-ready"
home.unlink(missing_ok=True)
port=27342
panel=ui.settings_panel(boot,port)
with tempfile.TemporaryDirectory(dir=work) as scratch:
    proc=subprocess.Popen([str(kernel),"--root",str(root),"--scratch",scratch,"--panel-port",str(port),"/sbin/launchd"],
                          cwd=work,env=boot.child_environment(),start_new_session=True,
                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        panel.start()
        start=time.monotonic()
        while time.monotonic()-start<360:
            procs=set(boot.kernel_processes(kernel).values())
            if proc.poll() is not None:
                raise RuntimeError("kernel exited before desktop")
            if home.exists() and home.read_bytes()==b"1\n" and 'launchd' in procs:
                print("IKERNEL desktop_ready=1 elapsed=%d" % (time.monotonic()-start),flush=True)
                break
            time.sleep(1)
        else:
            raise RuntimeError("no desktop")
        time.sleep(15)
        if not ui.reach_form(boot,panel,kernel,work,stop_at="manual_form"):
            raise RuntimeError("Empty form not seen in Settings")
        print("IKERNEL settings_seen=1 empty_form_seen=1 typed=0 submitted=0")
    finally:
        panel.stop_event.set()
        if boot.stop_kernel(kernel,proc,immediate=True):
            raise RuntimeError("cleanup failed")

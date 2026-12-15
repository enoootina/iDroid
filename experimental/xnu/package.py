# SPDX-License-Identifier: GPL-3.0-or-later
"""Build a standalone test application without changing either installed NetFix package."""
from pathlib import Path
import shutil
import sys
import xml.etree.ElementTree as ET
import zipfile
from stage import verify

OUT = Path("build/dual")
APP = OUT / "app"
PANEL = APP / "src/dev/idroid/panel"
ID = "dev.enoootina.netfix.xnu.services"
A = "{http://schemas.android.com/apk/res/android}"
BASE = "df4b0deb191b12256e20f8e62cd1d99cd147b7de9e4ea652a167b0326e0be64b"


def edit(file, old, new):
    s = file.read_text()
    if s.count(old) != 1:
        raise ValueError(f"{file.name}: ambiguous integration point {old}")
    file.write_text(s.replace(old, new))


def package(base):
    verify(base, BASE)
    for f in Path("experimental/xnu/panel").glob("*.java"):
        shutil.copyfile(f, PANEL / f.name)
    for d in (APP, OUT / 'src'):
        for f in d.rglob("*"):
            if f.suffix not in (".xml", ".java", ".c", ".h"):
                continue
            text = f.read_text()
            for before in ("dev.idroid.panel", "dev.enoootina.netfix.next"):
                for sep in (".", "_", "/"):
                    text = text.replace(before.replace(".", sep), ID.replace(".", sep))
            f.write_text(text.replace("NetFix Next", "NetFix XNU"))
    edit(PANEL / 'PanelLink.java', "static final int PORT = 27242;", "static final int PORT = 27542;")
    k = PANEL / "Kernel.java"
    edit(k, 'static synchronized State boot(Context c) {', '''static synchronized boolean liveForSwitch(Context c) {
        if (process != null && process.isAlive()) return true;
        panelPort = savedPort(c);
        return panelAnswers();
    }

    static synchronized State boot(Context c) {
        if (ModeLock.busy()) return State.FAILED;''')
    for sig in ('void shutdown()', 'void switchTo(Context c, Device d)'):
        edit(k, 'static synchronized ' + sig + ' {', 'static synchronized ' + sig + ' {\n        if (ModeLock.busy()) return;')
    edit(PANEL / "MainActivity.java", "super.onCreate(savedInstanceState);", """super.onCreate(savedInstanceState);
        if (ModeLock.busy()) {
            startActivity(new android.content.Intent(this,DualActivity.class)
                    .addFlags(android.content.Intent.FLAG_ACTIVITY_CLEAR_TOP));
            finish();
            return;
        }""")
    edit(PANEL / "SettingsActivity.java", "title.setText(R.string.settings_title);", """title.setText(R.string.settings_title);
        row(group(null), "Режим запуска", "iKernel или XNU", v -> {
            startActivity(new android.content.Intent(this,DualActivity.class)
                 .addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK | android.content.Intent.FLAG_ACTIVITY_CLEAR_TOP));
            finish();
        });
        if (ModeLock.busy()) return;""")
    manifest = APP / "AndroidManifest.xml"
    ET.register_namespace("android", A[1:-1])
    tree = ET.parse(manifest)
    root = tree.getroot()
    root.find('uses-sdk').set(A+'minSdkVersion', '33')
    app = root.find('application')
    assert root.get("package")==ID and app.get(A+"label")=="NetFix XNU"
    root.insert(1, ET.Element("uses-permission", {A+"name":"android.permission.FOREGROUND_SERVICE_SPECIAL_USE"}))
    main = next(a for a in app.findall('activity') if a.get(A+"name")==".MainActivity")
    main.set(A+"exported", "false")
    launcher = ET.SubElement(app, 'activity', {A+"name":".DualActivity", A+"exported":"true",
                            A+"launchMode":"singleTop", A+"theme":"@android:style/Theme.Material.NoActionBar"})
    for c in list(main):
        main.remove(c)
        launcher.append(c)
    ET.SubElement(app,"activity",{A+"name":"com.asoft.ios.XnuViewer", A+"exported":"false",
                      A+"theme":"@android:style/Theme.Material.NoActionBar"})
    service = ET.SubElement(app,"service",{A+"name":"com.asoft.ios.XnuRuntime",A+"exported":"false",
                           A+"foregroundServiceType":"specialUse"})
    ET.SubElement(service, "property", {A+"name":"android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE",
        A+"value":"User-initiated iOS guest preparation and foreground session, stopped from the notification."})
    app.set(A+"label","NetFix XNU Services")
    tree.write(manifest, encoding="utf-8", xml_declaration=True)
    rebuild = ("libikernel.so","libfwprep.so","libidroidpanel.so","libidroidrelay.so")
    # Only the previous signed guest utilities, GPU stack and third-party notices are unchanged.
    with zipfile.ZipFile(base) as z:
        for name in z.namelist():
            if name.endswith("/") or not name.startswith(("assets/", "lib/arm64-v8a/")):
                continue
            if ".." in Path(name).parts or Path(name).name in rebuild:
                continue
            dest = OUT / name
            if dest.exists():
                raise RuntimeError("Payload name collision " + name)
            dest.parent.mkdir(parents=True,exist_ok=True)
            dest.write_bytes(z.read(name))
    for name in ('assets/daemons/idroid-installd', 'assets/daemons/idroid-dns',
                 'lib/arm64-v8a/libgpuhost.so','assets/NOTICES.txt'):
        if not (OUT/name).is_file():
            raise ValueError(name)
    with (OUT / 'assets/NOTICES.txt').open('a') as f:
        f.write('\nNetFix XNU. Source and component notices in assets/xnulicenses.\n')
        f.write('https://github.com/alpersamur3/asoft-hosted\nhttps://github.com/alpersamur3/asoft-ios-android\n')
        for path in sorted((OUT / 'assets/xnulicenses').glob('*')):
            if path.is_file():
                f.write(path.read_text()+'\n')


if __name__ == '__main__':
    package(Path(sys.argv[1]))

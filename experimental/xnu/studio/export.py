# SPDX-License-Identifier: GPL-3.0-or-later
"""Generate an editable project from the exact reviewed staging tree, never a checkout of the user's phone."""
from pathlib import Path
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile

HERE = Path(__file__).resolve().parent
STAGE = Path('build/dual')
OUT = Path('build/NetFixFold')
MAIN = OUT / 'app/src/main'
NS = 'dev.enoootina.netfix.xnu.fold'
ANDROID = '{http://schemas.android.com/apk/res/android}'


def copy(source, dest):
    if dest.exists() or source.is_symlink():
        raise ValueError(str(source))
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, dest)


def java(source, mode='main'):
    match = re.search(r'(?m)^package\s+([a-zA-Z0-9_.]+)\s*;', source.read_text())
    package = match.group(1) if match else ''
    if package not in ('com.asoft.ios', NS):
        raise ValueError(source)
    copy(source, OUT / 'app/src' / mode / 'java' / package.replace('.', '/') / source.name)


def export(work):
    shutil.copytree(HERE / 'template', OUT)
    for item in ('gradlew', 'gradlew.bat', 'gradle/wrapper/gradle-wrapper.jar',
                 'gradle/wrapper/gradle-wrapper.properties'):
        copy(work / 'base' / item, OUT / item)
    copy(Path('LICENSE'), OUT / 'LICENSE')
    copy(HERE / 'handoff.md', OUT / 'AGENTS.md')
    copy(work / 'NetFix-USB.jar', OUT / 'tools/NetFix-USB.jar')
    for name in ('NetFixMonitor.java', 'README.ru.md', 'NetFix-USB.cmd'):
        copy(HERE.parent / 'desktop' / name, OUT / 'tools' / name)
    for p in (OUT / 'NetFix.cmd', OUT / 'tools/NetFix-USB.cmd'):
        p.write_bytes(p.read_bytes().replace(b'\r\n', b'\n').replace(b'\n', b'\r\n'))
    for tree in (STAGE / 'app/src', STAGE / 'src'):
        for source in tree.rglob('*.java'):
            java(source)
    for test in ('Jobs', 'DisplayState', 'Report', 'Fold', 'Viewport', 'Network'):
        java(HERE.parent / 'tests' / (test + 'Test.java'), 'test')
    java(HERE.parent / 'tests/TestFiles.java', 'test')
    java(HERE / 'LocalTests.java', 'test')
    ET.register_namespace('android', ANDROID[1:-1])
    manifest = ET.parse(STAGE / 'app/AndroidManifest.xml')
    root = manifest.getroot()
    assert root.attrib.pop('package') == NS
    sdk = root.find('uses-sdk')
    assert sdk.get(ANDROID+'minSdkVersion') == sdk.get(ANDROID+'targetSdkVersion') == '33'
    root.remove(sdk)
    # The Gradle plugin writes this property from jniLibs.useLegacyPackaging.
    assert root.find('application').attrib.pop(ANDROID+'extractNativeLibs') == 'true'
    manifest.write(MAIN / 'AndroidManifest.xml', encoding='utf-8', xml_declaration=True)
    shutil.copytree(STAGE / 'app/res', MAIN / 'res')
    with zipfile.ZipFile('build/verified/NetFix-XNU.apk') as apk:
        for name in apk.namelist():
            if name.endswith('/') or not name.startswith(('assets/', 'lib/arm64-v8a/')):
                continue
            assert '..' not in Path(name).parts
            target = MAIN / ('jniLibs/' + name[4:] if name.startswith('lib/') else name)
            source = STAGE / name
            assert source.read_bytes() == apk.read(name), name
            copy(source, target)
    sha = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()
    (OUT / 'SOURCE.txt').write_text('https://github.com/enoootina/iDroid/tree/' + sha +
            '\nhttps://github.com/alpersamur3/asoft-ios-android/tree/c6d9f02de10e47fccddaf26c2d2969dfe38102f5\n'
            'https://github.com/alpersamur3/asoft-hosted/tree/1fdda34971a6e85e234e20c5048365165d9d9fed\n')
    (OUT / '.gitignore').write_text('.gradle/\n.idea/\nbuild/\nlocal.properties\n*.iml\n*.jks\n*.keystore\n*.p12\n*.apk\n*.log\n')
    files = [x for x in OUT.rglob('*') if x.is_file()]
    assert not any(x.name == 'local.properties' or x.suffix.lower() in
                   ('.key','.jks','.p12','.keystore','.apk','.ipsw','.dmg','.img','.kc') for x in files)
    assert len(files) == len({x.as_posix().casefold() for x in files})
    print('STUDIO exported files', len(files), 'max relative path', max(len(str(x.relative_to(OUT))) for x in files))


if __name__ == '__main__':
    export(Path(sys.argv[1]))

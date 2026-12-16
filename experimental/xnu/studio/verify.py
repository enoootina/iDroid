# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify a Windows build without a device. No provenance inferred from names."""
from pathlib import Path
import xml.etree.ElementTree as ET
import zipfile
import re

app = Path('app')
results = list((app/'build/test-results/testDebugUnitTest').glob('TEST-*.xml'))
assert len(results) == 1
suite = ET.parse(results[0]).getroot()
assert int(suite.get('tests')) == 6
assert all(suite.get(key)=='0' for key in ('failures','errors','skipped'))
apk = app/'build/outputs/apk/debug/app-debug.apk'
with zipfile.ZipFile(apk) as z:
    assert z.testzip() is None
    # Android Studio debug builds may put the app and its support code into
    # separate DEX files. Require the full descriptors somewhere in the APK.
    dex = {n: z.read(n) for n in z.namelist() if re.fullmatch(r'classes(?:[1-9][0-9]*)?\.dex', n)}
    assert 'classes.dex' in dex and all(data.startswith(b'dex\n') for data in dex.values())
    for cls in ('FoldDisplay', 'XnuRuntime', 'XnuViewer', 'XnuReport'):
        descriptor = ('Lcom/asoft/ios/' + cls + ';').encode('ascii')
        found = [n for n, data in dex.items() if descriptor in data]
        assert found, cls
        print('PASS Windows APK class', cls, *found)
    for folder, prefix in (('jniLibs', 'lib'), ('assets', 'assets')):
        root = app/'src/main'/folder
        files = [p for p in root.rglob('*') if p.is_file()]
        assert files
        for p in files:
            name = prefix + '/' + p.relative_to(root).as_posix()
            assert z.read(name) == p.read_bytes(), name
        print('PASS Windows APK byte comparison', folder, len(files))
print('PASS six JVM tests and Windows debug APK')

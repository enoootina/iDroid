# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify a Windows build without a device. No provenance inferred from names."""
from pathlib import Path
import xml.etree.ElementTree as ET
import zipfile

app = Path('app')
results = list((app/'build/test-results/testDebugUnitTest').glob('TEST-*.xml'))
assert len(results) == 1
suite = ET.parse(results[0]).getroot()
assert int(suite.get('tests')) == 6
assert all(suite.get(key)=='0' for key in ('failures','errors','skipped'))
apk = app/'build/outputs/apk/debug/app-debug.apk'
with zipfile.ZipFile(apk) as z:
    assert z.testzip() is None
    assert b'FoldDisplay' in z.read('classes.dex')
    for folder, prefix in (('jniLibs', 'lib'), ('assets', 'assets')):
        root = app/'src/main'/folder
        files = [p for p in root.rglob('*') if p.is_file()]
        assert files
        for p in files:
            name = prefix + '/' + p.relative_to(root).as_posix()
            assert z.read(name) == p.read_bytes(), name
        print('PASS Windows APK byte comparison', folder, len(files))
print('PASS six JVM tests and Windows debug APK')

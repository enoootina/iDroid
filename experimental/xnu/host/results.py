# SPDX-License-Identifier: GPL-3.0-or-later
"""Only public stages and counts from a fresh guest. Never publish guest output."""
import re
from pathlib import Path

root = Path('build/test-guest/hosted27')
err = Path('build/errors').read_text(errors='replace')
if err:
    for s in err.splitlines():
        if re.search(r'(?:Exception|Error)(?::|$)|^\s*at com\.asoft\.ios\.', s):
            print(re.sub(r'https?://\S+|[\w/+=-]{28,}', '[omitted]', s.strip())[:152])
boot = root / 'boot.txt'
if boot.exists():
    content = boot.read_bytes()
    for word in (b'kernel:', b'Darwin Kernel Version', b'launchd', b'SpringBoard', b'backboardd',
                 b'guest ready: first frame', b'panic(', b'panic(cpu', b'no such file', b'Fatal'):
        print('XNU_EVENT', word.decode(), content.count(word))
    for line in content.splitlines():
        if b'xnuhost E ' in line and len(line)<250:
            print('XNU_ERROR',re.sub(rb'https?://\S+|[\w/+=-]{28,}',b'[omitted]',line[:140]).decode(errors='replace'))
helper = root / 'helper.log'
if helper.exists():
    data = helper.read_text(errors='replace')
    print('VM_ERRORS', len(data), 'cpu', data.count('cpu'), 'device', data.count('device'))
    for s in data.splitlines()[:2]:
        if s.startswith('qemu-system-'):
            print(s[:150])

# SPDX-License-Identifier: GPL-3.0-or-later
"""Materialize the pinned MIT rootless setup dependency, outside the git tree."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile

SOURCE = 'c6d9f02de10e47fccddaf26c2d2969dfe38102f5'
RELEASE = '216618795eebb1a820e466852b776bda63383c2e103694988d2e5258a6764e63'
ENGINE = '24372a1f5dea3794e97d3d5cd7ee42a9f9ecccab3dcef9e42e25ef999ab7ccf6'
COMMON = '''HostedSetupPlan HostedSetupCore HostedKernelJob HostedKernelImport HostedManifest HostedCurrency
HostedSeedJob HostedImage HostedHashList HostedKit Io MiniJson Unpack IpswFetch CdnEdges TarIo HostedSelftest'''
ANDROID = '''Render HostedGesture HostedScreen HostedScreenView HostedTouch HostedInputLink HostedOverlay HostedNet HostedDisplay'''


def verify(path, ref):
    if hashlib.sha256(path.read_bytes()).hexdigest() != ref:
        raise ValueError(f'Unexpected SHA-256 for {path.name}')


def between(s, start, end, new):
    assert s.count(start) == 1, start
    a = s.index(start)
    b = s.index(end, a)
    return s[:a] + new + s[b:]


def portable_job(s):
    # Only replace the platform adapter for the two disposable preparation VMs.
    # Leave inventory, hash checks, image construction and verification intact.
    s = s.replace('import android.content.Context;', '').replace('Context c', 'VmTools c')
    s = s.replace('c.getAssets().open(name)', 'c.asset(name)')
    s = between(s, '    private static void qemuImg(', '\n    }', '''    private static void scratch(File path) throws IOException {
        try (RandomAccessFile file = new RandomAccessFile(path, "rw")) {
            file.setLength(SCRATCH_BYTES);
        }''')
    s = s.replace('Helper.endLeftover(c, jd);', 'c.checkJob(jd);')
    s = s.replace('qemuImg(c, "create", "-q", "-f", "qcow2", scratch.getPath(), String.valueOf(SCRATCH_BYTES));',
                  'scratch(scratch);').replace('scratch.qcow2', 'scratch.raw')
    s = s.replace('scratch, "qcow2"', 'scratch, "raw"')
    s = between(s, '            int ram = Helper.ramMiB(', '            if (r.rc != 0)', '''            VmTools.Result r = c.run(all, cpus, jd, l, e.cancelled);
''')
    s = s.replace('Helper.Disk', 'VmTools.Disk').replace('Helper.Listener', 'VmTools.Listener')
    s = s.replace('AppLog.note(c, ', 'e.progress.log(')
    return s


def stage(up, apk, out, android):
    git = ['git', '-C', str(up)]
    if subprocess.check_output(git + ['rev-parse', 'HEAD'], text=True).strip() != SOURCE:
        raise ValueError('Unreviewed source revision')
    subprocess.run(git + ['diff', '--exit-code', 'HEAD', '--', 'app/src/main', 'setup'], check=True)
    verify(apk, RELEASE)
    src, assets, libs = out / 'src', out / 'assets', out / 'lib/arm64-v8a'
    for d in (src, assets, libs):
        d.mkdir(exist_ok=False, parents=True)
    own = Path(__file__).parent
    for folder in ('common', 'android' if android else 'host'):
        for f in (own / folder).glob('*.java'):
            shutil.copyfile(f, src / f.name)
    java = up / 'app/src/main/java/com/asoft/ios'
    for name in COMMON.split() + (ANDROID.split() if android else []):
        f = java / (name + '.java')
        code = f.read_text()
        if name in ('HostedSeedJob', 'HostedKernelJob'):
            code = portable_job(code)
        if name == 'HostedScreenView':
            # Only expose the atomic total already maintained by libxhscreen.
            # Do not request screenshots or enable per-frame disk logging.
            anchor = '    int frameWidth() {'
            if code.count(anchor) != 1:
                raise ValueError('unexpected display adapter')
            code = code.replace(anchor,'    long postedFrames() { return screen.stats()[0]; }\n' + anchor)
        if name == 'HostedSetupCore':
            code = code.replace('PhoneSetup.Progress', 'XnuSetup.Progress')
            code = code.replace('HostedAddon.ADDON', '"kernel.kc.gpuaddon"')
            code = code.replace('HostedAddon.LIST', '"kernel.kc.gpuaddon.cdhashes"')
        (src / f.name).write_text(code)
    with zipfile.ZipFile(apk) as z:
        wanted = {'libxnuhost.so'}
        if android:
            wanted.update(('librender.so', 'liboneiosaudio.so', 'libxhscreen.so', 'libqemu.so', 'libunpack.so'))
            wanted.update(p.split('/')[-1] for p in z.namelist()
                          if p.startswith('lib/arm64-v8a/lib_lib') and p.endswith('.so')
                          and 'vulkan' not in p)
        for name in wanted:
            (libs / name).write_bytes(z.read('lib/arm64-v8a/' + name))
        verify(libs / 'libxnuhost.so', ENGINE)
        (libs / 'libxnuhost.so').chmod(0o755)
        for name in ('helper/Image.gz.bin', 'helper/initrd.gz.bin', 'setup/hosted27.json',
                     'setup/phone/prelude.sh', 'setup/phone/jobs/hosted27-kernel.sh',
                     'setup/phone/jobs/hosted27-seed.sh'):
            p = assets / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(z.read('assets/' + name))
            if name.startswith('setup/') and p.read_bytes() != (up / name).read_bytes():
                raise ValueError('unexpected recipe: ' + name)
        meta = json.loads(z.read('assets/setup/asoft-setup.json'))['shared']['files']['fcsKeys']
        (assets / 'setup/distribution.txt').write_text(meta['url'] + '\n' + meta['sha256'] + '\n')
        # Preserve upstream notices with the binaries used by this build.
        for n in z.namelist():
            if n.startswith('assets/') and any(w in n.lower() for w in ('notice', 'license', 'credits')):
                if '..' in Path(n).parts or n.endswith('/'):
                    continue
                q = assets / 'xnulicenses' / n
                q.parent.mkdir(parents=True, exist_ok=True)
                q.write_bytes(z.read(n))
    (assets / 'xnulicenses').mkdir(exist_ok=True)
    for name in ('LICENSE', 'CREDITS.md'):
        shutil.copyfile(up / name, assets / 'xnulicenses' / name)


if __name__ == '__main__':
    stage(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4] == 'android')

# SPDX-License-Identifier: GPL-3.0-or-later
"""Check and extract only the pinned runtime binaries for Linux ARM64 CI."""

import hashlib, json, os, pathlib, re, stat, subprocess, tempfile, zipfile

source = pathlib.Path(os.environ['RUNTIME_SOURCE_DIR']).resolve()
output = pathlib.Path(os.environ['RUNTIME_PUBLIC_DIR']).resolve()
output.mkdir(parents=True, exist_ok=True)
production = os.environ['PRODUCTION_SHA']
baseline = os.environ['BASELINE_PRODUCTION_SHA']
guest_source = os.environ['GUEST_SOURCE_SHA']
runtime_kind = os.environ['RUNTIME_KIND']
modes = {'acm-audit-only': 'netfix-acm-probe',
         'acm-empty-context-experiment': 'netfix-settings-compat'}
if runtime_kind not in modes:
    raise SystemExit('Unreviewed ACM runtime mode')
kernel_branch = modes[runtime_kind]
kernel_digest = os.environ['ACM_KERNEL_SHA256']
zip_digest = os.environ['ACM_KERNEL_ZIP_SHA256']
if not all(re.fullmatch(r'[0-9a-f]{64}', value) for value in (kernel_digest, zip_digest)):
    raise SystemExit('Invalid diagnostic binary pin')
def positive_pin(name):
    value = os.environ[name]
    if not re.fullmatch(r'[1-9][0-9]{0,19}', value):
        raise SystemExit('Invalid diagnostic artifact pin')
    return int(value)
repo = 'enoootina/iDroid'
# Independently reviewed PR 17 merge used by the phone APK gf596594.
apk_build = 'f59659432b5c837c5cdd6b1d0910938aba45533a'
apk_tree = '47081caa41d530e7f1ed502f7cf16f162715474f'

def git(*args):
    return subprocess.check_output(['git', '-C', str(source), *args], text=True).strip()

def api(path):
    return json.loads(subprocess.check_output(['gh', 'api', 'repos/' + repo + '/' + path]))

if git('rev-parse', 'HEAD') != production:
    raise SystemExit('Diagnostic checkout is not the pinned revision')
production_tree = git('rev-parse', production + '^{tree}')
if git('rev-parse', baseline + '^{tree}') != apk_tree or production_tree == apk_tree:
    raise SystemExit('Baseline/probe tree relationship differs from the reviewed change')
subprocess.run(['git', '-C', str(source), 'merge-base', '--is-ancestor', baseline, production], check=True)
probe_changes = git('diff', '--name-only', baseline, production).splitlines()
probe_allowed = {'.github/workflows/netfix-acm-build.yml', 'docs/development.md', 'kernel/acm_audit.h', 'kernel/iokit.cpp', 'kernel/main.cpp', 'tests/host/acm_audit_test.cpp', 'tests/host/iokittest.cpp'}
if runtime_kind == 'acm-empty-context-experiment':
    probe_allowed |= {'CMakeLists.txt', 'scripts/test-host.sh',
                      'kernel/acm_context.cpp', 'kernel/acm_context.h', 'kernel/acm_context_bridge.h',
                      'tests/host/acm_context_test.cpp', 'tests/host/acm_context_bridge_test.cpp',
                      'kernel/auth_trace.h', 'tests/host/auth_trace_test.cpp'}
    probe_allowed |= {'kernel/bsd.cpp', 'kernel/open_lock.h', 'tests/host/open_lock_test.cpp',
                      'tools/fwprep/launchd.go', 'tools/fwprep/netfix_hsa_test.go'}
reviewed_tree = 'a0a207f05456b142dc811b891b1b4da48e108d81'
link_build = '027fe3bde02da895301536e813f515f0160110e9'
event_build = '6d37f0e1680c52a12aa5f9ffd871b292c326c34d'
type_build = '0e02da30ee0d8610065ca9ff638efb0debd6f119'
ipc_build = '92170a85b9ff56bf060478554e18ef0d5fd288b4'
volume_build = '9d57dfa860126d36acbf1a63e542cc162eedc446'
matching_build = 'bd085ac15e2b4225925a659cc6f8cc6f1fc0ff65'
iterator_build = '49de35f820f4c5f5cfbad1785d83946740ca36d6'
lab_build = '735c40911d906b995d8d1f8d6071d3000280c3e2'
oneplus_build = '460b9cffeab471d6f29009f160be41e00eee4565'
profiles = {
    oneplus_build: ('restored', '7b287859ed794f1b218f9aa3166928c2d3d0da18'),
    lab_build: ('restored', 'e80ed4b9f0435a2d8109ddf7d6388aa8ddf6957d'),
    iterator_build: ('restored', 'b56020ad78e986bfda2b6b0c87d3704669f61594'),
    matching_build: ('restored', '5b0b1bace1553bcd245e8d3b1da2975ad08258a4'),
    volume_build: ('restored', 'a1d2451acb5da7eafe51b6e3bd6c12848e504221'),
    ipc_build: ('restored', 'b62c89ff5e7867088bba8f485c2a2b5ea2c754d2'),
    type_build: ('restored', '6f16fd8478efa5d4af76c966769370b8d5b1cce4'),
    event_build: ('restored', '86a2bdaddec8a38fc2ceeed1683d4faca6f6159a'),
    link_build: ('restored', 'f848cd74da6480e529509083a6d83aafe9b4780a'),
    '3d7484f7d3ffab7f28c40d901c2aa6845a2ab66f': ('restored', '9775ff3dc6f6d9e0a2973c98ebd63efc9a0aa7c8'),
    'd374be53d5aaafa08c94a4522993ebcb9b2ef310': ('restored', '40318724a441feab9bc250133e03502ce4a1527b'),
    '424636cfab81fc8a2b3f8509d4f95c2b96a77216': ('restored', '2a638dad1e2a2646879cec9385c0b6d732d83832'),
    '211d59584085e634e09748548245f37e9c927889': ('control', 'df1fd2450edb67e3218a16e6c29cae619a8844ec'),
    'f599e938d4327530ccba6b012eaf3f3e08fc027d': ('restored', '136d6c6780c6dbb4de69a5c830be7a44bd20acdf'),
    '6884e765e7312c639a7017e650c01f0d20a404f8': ('restored', '140f3d58fbf3d0a18d66d9fbf87930569b6e1787'),
}
if production in profiles and runtime_kind == 'acm-empty-context-experiment':
    profile, reviewed_tree = profiles[production]
    if 'SETTINGS_PROFILE' in os.environ and os.environ['SETTINGS_PROFILE'] != profile:
        raise SystemExit('Settings profile does not match the reviewed firmware tools')
    if profile == 'restored':
        probe_allowed.add('tools/fwprep/netfix_settings_test.go')
    probe_allowed |= {'kernel/auth_parent.h', 'kernel/auth_storage.h', 'kernel/log.cpp', 'kernel/log.h',
                      'kernel/trap.cpp', 'tests/host/auth_parent_test.cpp', 'tests/host/auth_storage_test.cpp'}
    if production in (event_build, type_build, ipc_build, volume_build, matching_build, iterator_build, lab_build, oneplus_build):
        probe_allowed |= {'docs/architecture.md', 'kernel/bsd_net.cpp', 'kernel/trap.h', 'tests/host/socktest.cpp'}
    if production in (link_build, event_build, type_build, ipc_build, volume_build, matching_build, iterator_build, lab_build, oneplus_build):
        kernel_branch = 'netfix-settings-link'
        probe_allowed.add('kernel/bsd_if.cpp')
    if production in (link_build, event_build, type_build, ipc_build, volume_build, matching_build, iterator_build, lab_build, oneplus_build, '424636cfab81fc8a2b3f8509d4f95c2b96a77216',
                       'd374be53d5aaafa08c94a4522993ebcb9b2ef310',
                       '3d7484f7d3ffab7f28c40d901c2aa6845a2ab66f'):
        probe_allowed.add('kernel/auth_origin.h')
    if production in (ipc_build, volume_build, matching_build, iterator_build, lab_build, oneplus_build):
        kernel_branch = 'netfix-settings-ipc'
        probe_allowed |= {'kernel/bsd_fs.cpp', 'kernel/named_sem.h', 'tests/host/named_sem_test.cpp'}
    if production in (volume_build, matching_build, iterator_build, lab_build, oneplus_build):
        kernel_branch = 'netfix-settings-volumes'
        probe_allowed |= {'tools/fwprep/registry.go', 'tools/fwprep/netfix_volume_test.go'}
    if production in (matching_build, iterator_build, lab_build, oneplus_build):
        kernel_branch = 'netfix-settings-iokit'
    if production in (iterator_build, lab_build, oneplus_build):
        kernel_branch = 'netfix-settings-iterators'
        probe_allowed.add('kernel/object_list.h')
    if production in (lab_build, oneplus_build):
        kernel_branch = 'netfix-settings-provider'
        probe_allowed |= {'kernel/fp_service_lab.h', 'kernel/ipc.cpp'}
    if production == oneplus_build:
        kernel_branch = 'netfix-settings-oneplus'
        probe_allowed |= {'docs/netfix-settings-provider.ru.md', 'kernel/network_link.h',
                          'app/src/dev/idroid/panel/NetworkLink.java', 'app/src/dev/idroid/panel/LinkQuality.java',
                          'tests/host/LinkQualityTest.java', 'tests/host/network_link_test.cpp'}
if production_tree != reviewed_tree:
    raise SystemExit('Unexpected kernel and fwprep tree')
if set(probe_changes) != probe_allowed:
    raise SystemExit('Diagnostic source differs from the reviewed paths for its mode')
subprocess.run(['git', '-C', str(source), 'merge-base', '--is-ancestor', guest_source, baseline], check=True)
changed = git('diff', '--name-only', guest_source, baseline).splitlines()
allowed = {'scripts/test-guest.sh', 'tests/guest/portsets.c', 'tests/guest/settid.c'}
if set(changed) != allowed:
    raise SystemExit('Guest artifact source comparison differs from the reviewed test-only changes')

specs = [
    {'name': 'acm-kernel', 'id': positive_pin('ACM_KERNEL_ARTIFACT_ID'),
     'run': positive_pin('ACM_KERNEL_RUN_ID'), 'branch': kernel_branch,
     'source': production, 'job': 'build', 'size': positive_pin('ACM_KERNEL_ZIP_SIZE'),
     'workflow': '.github/workflows/netfix-acm-build.yml',
     'sha256': zip_digest,
     'files': {'android/ikernel': 'build/android/ikernel'}},
    {'name': 'guest', 'id': 16782264889, 'run': 49334798544,
     'branch': 'netfix-stability-bundle',
     'source': guest_source, 'job': 'guest-build', 'size': 369369,
     'workflow': '.github/workflows/test.yml',
     'sha256': '125f57ce3a7cae183adc7265f44dd0c5fc91297da7e6f4677bc3199b687f3562',
     'files': {'netfix-dns-bridge': 'build/guest/netfix-dns-bridge',
               'netfix-installer': 'build/guest/netfix-installer'}},
]
report = {'production_source': production, 'production_tree': production_tree,
          'runtime_kind': runtime_kind, 'baseline_production_source': baseline,
          'phone_apk_source_equivalent': False, 'probe_source_diff': probe_changes,
          'phone_apk_build': apk_build, 'phone_apk_source_tree': apk_tree,
          'guest_source': guest_source, 'guest_source_diff': changed,
          'harness_source': subprocess.check_output(
              ['git', '-C', 'harness', 'rev-parse', 'HEAD'], text=True).strip(),
          'full_guest_gate': 'NOT_RUN', 'signin_result': 'NOT_EVALUATED', 'artifacts': []}
with tempfile.TemporaryDirectory(prefix='netfix-artifacts-', dir=os.environ['RUNNER_TEMP']) as temp:
    for spec in specs:
        metadata = api('actions/artifacts/' + str(spec['id']))
        origin = metadata.get('workflow_run', {})
        if (metadata.get('id') != spec['id'] or metadata.get('name') != spec['name']
            or metadata.get('expired') is not False or metadata.get('size_in_bytes') != spec['size']
            or metadata.get('digest') != 'sha256:' + spec['sha256']
            or origin.get('id') != spec['run'] or origin.get('head_sha') != spec['source']
            or origin.get('head_branch') != spec['branch']
            or origin.get('repository_id') != 1493751078
            or origin.get('head_repository_id') != 1493751078):
            raise SystemExit('Pinned artifact metadata mismatch: ' + spec['name'])
        run = api('actions/runs/' + str(spec['run']))
        if (run.get('head_sha') != spec['source'] or run.get('status') != 'completed'
            or run.get('head_branch') != spec['branch']
            or run.get('repository', {}).get('full_name') != repo
            or run.get('head_repository', {}).get('full_name') != repo
            or run.get('path') != spec['workflow']):
            raise SystemExit('Artifact workflow provenance mismatch: ' + spec['name'])
        if spec['name'] == 'acm-kernel' and run.get('conclusion') != 'success':
            raise SystemExit('Diagnostic kernel build and ARM64 IOKit checks must both succeed')
        jobs = api('actions/runs/' + str(spec['run']) + '/jobs?per_page=100')['jobs']
        if not any(j.get('name') == spec['job'] and j.get('conclusion') == 'success' for j in jobs):
            raise SystemExit('Artifact producer job did not succeed: ' + spec['name'])
        if spec['name'] == 'acm-kernel' and not any(
                j.get('name') == 'iokit' and j.get('conclusion') == 'success' for j in jobs):
            raise SystemExit('The pinned diagnostic must pass its native ARM64 IOKit checks')
        if spec['name'] == 'acm-kernel' and not any(
                j.get('name') == 'fwprep' and j.get('conclusion') == 'success' for j in jobs):
            raise SystemExit('The pinned fwprep tests must pass')
        archive_path = pathlib.Path(temp) / (str(spec['id']) + '.zip')
        with archive_path.open('wb') as stream:
            subprocess.run(['gh', 'api', 'repos/' + repo + '/actions/artifacts/' + str(spec['id']) + '/zip'],
                           stdout=stream, check=True)
        with archive_path.open('rb') as stream:
            digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        if digest != spec['sha256'] or archive_path.stat().st_size != spec['size']:
            raise SystemExit('Artifact ZIP digest/size mismatch: ' + spec['name'])
        files = []
        with zipfile.ZipFile(archive_path) as archive:
            names = archive.namelist()
            for member, relative in spec['files'].items():
                if names.count(member) != 1:
                    raise SystemExit('Missing or duplicate pinned artifact member: ' + member)
                info = archive.getinfo(member)
                mode = info.external_attr >> 16
                if info.is_dir() or stat.S_ISLNK(mode) or not 0 < info.file_size < 256 * 1024 * 1024:
                    raise SystemExit('Invalid artifact member: ' + member)
                destination = source / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                file_hash = hashlib.sha256()
                with archive.open(info) as inp, destination.open('wb') as out:
                    while chunk := inp.read(1024 * 1024):
                        out.write(chunk)
                        file_hash.update(chunk)
                destination.chmod(0o755)
                with destination.open('rb') as binary:
                    header = binary.read(32)
                if member == 'android/ikernel':
                    valid = header[:6] == b'\x7fELF\x02\x01' and int.from_bytes(header[18:20], 'little') == 183
                else:
                    valid = header[:4] == b'\xcf\xfa\xed\xfe' and int.from_bytes(header[4:8], 'little') == 0x100000c
                if not valid:
                    raise SystemExit('Artifact is not the expected ARM64 binary: ' + member)
                if member == 'android/ikernel' and file_hash.hexdigest() != kernel_digest:
                    raise SystemExit('Diagnostic kernel binary digest mismatch')
                files.append({'path': relative, 'sha256': file_hash.hexdigest(), 'size': info.file_size})
        report['artifacts'].append({'id': spec['id'], 'name': spec['name'], 'run': spec['run'],
                                    'source': spec['source'], 'zip_sha256': digest, 'files': files,
                                    'producer_job': spec['job'], 'producer_job_conclusion': 'success',
                                    'full_workflow_conclusion': run.get('conclusion')})
        print('NETFIX_RUNTIME artifact_verified name=' + spec['name'] + ' id=' + str(spec['id']))
(output / 'artifact-provenance.json').write_text(json.dumps(report, indent=2) + '\n')
with open(os.environ['GITHUB_STEP_SUMMARY'], 'a') as summary:
    summary.write('## Pinned iDroid runtime diagnostic\n\n')
    summary.write('ACM diagnostic source: `' + production + '`; mode `' + runtime_kind + '`. This is a diagnostic change from the phone APK, not the same source tree.\n\n')
    summary.write('Verified production baseline: `' + baseline + '`. Audit mode rejects every method; empty-context mode tests only the context interface and does not implement credential, key or attestation success.\n\n')
    summary.write('Guest source: `' + guest_source + '`; only unchanged DNS and installer binaries reused.\n\n')
    summary.write('ZIP digests, producer jobs and extracted binary hashes verified. Full guest/ABI gates are not run; interactive results require review and do not automatically prove sign-in.\n')

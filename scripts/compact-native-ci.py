#!/usr/bin/env python3
"""Run the complete ordinary/native Pluto CI on a dedicated 10 GiB workspace."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading


PROJECT = Path(__file__).resolve().parents[1]


def load_script(name, filename):
    spec = importlib.util.spec_from_file_location(name, PROJECT / 'scripts' / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


space = load_script('pluto_native_ci_space', 'native_ci_space.py')


def dedicated_environment(root, socket, run_dir, backend):
    env = {name: os.environ[name] for name in (
        'PATH', 'HOME', 'USER', 'LOGNAME', 'LANG', 'LC_ALL', 'SSL_CERT_FILE', 'SSL_CERT_DIR',
        'HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY', 'http_proxy', 'https_proxy', 'no_proxy',
    ) if name in os.environ}
    for name in (*space.WORK_PATH_VARS, 'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_STATE_HOME'):
        target = run_dir / name.lower().replace('_', '-')
        target.mkdir(mode=0o700)
        env[name] = str(target)
    env.update(
        DOCKER_HOST='unix://' + str(socket), DOCKER_BUILDKIT='0',
        GOENV='off', GOTOOLCHAIN='local', GOTELEMETRY='off',
        PLUTO_GO_CI_COMPACT_ROOT=str(root), PLUTO_GO_CI_DOCKER_HOST='unix://' + str(socket),
        PLUTO_GO_CI_BULK_INPUTS=str(backend), PLUTO_GO_CI_C01_ALLOWED_RUNNING_IDS='[]',
    )
    return env


def read_prepared_environment(path, root, device):
    env = {}
    keys = {
        'PLUTO_GO_CI_BULK_INPUTS', 'PLUTO_GO_CI_C01_IMAGE', 'PLUTO_GO_CI_C01_SOURCE_INPUTS',
        'PLUTO_GO_CI_C01_TEST_BINARY', 'PLUTO_GO_CI_SYNCSTATE_TEST_BINARY', 'PLUTO_GO_CI_TEST_BINARIES',
        'PLUTO_GO_CI_C01_OWNER', 'PLUTO_GO_CI_C01_CONVERTER', 'STAGE3_PLUTO_BINARY', 'GOMAXPROCS', 'GOMEMLIMIT',
    }
    for line in path.read_text().splitlines():
        name, value = line.split('=', 1)
        if name in env or name not in keys:
            raise ValueError(f'Unexpected preparation output: {name}')
        if name not in {'PLUTO_GO_CI_C01_IMAGE', 'GOMAXPROCS', 'GOMEMLIMIT'}:
            space.contained(value, root, device)
        env[name] = value
    if env.keys() != keys:
        raise ValueError('Preparation output does not include the complete native CI inputs')
    return env


def validate_ci_evidence(base):
    from_exit = list(base.glob('ordinary-*'))
    if len(from_exit) != 1:
        raise ValueError('Expected one actual ordinary CI evidence directory')
    ordinary = from_exit[0]
    source = json.loads((ordinary / 'native-scopes.json').read_bytes())
    expected = set(load_script('pluto_go_ci', 'go-ci.py').NATIVE_SCOPES.values())
    scopes = source.get('scopes', {})
    if source.get('schema') != 'pluto.native-ci-scopes.v1' or set(scopes) != expected or any(
        value.get('actualRunnerExit') != 0 or value.get('actualCaptureExit') != 0
        for value in scopes.values()
    ):
        raise ValueError('Missing actual native success receipts')
    result = json.loads((ordinary / 'report.json').read_bytes())
    if result.get('status') != 'PASS_REQUIRED_ORDINARY_GO_TEST_SUITE' or not result.get('completeInventoryAccounted') or any(
        result.get(field) != 0 for field in (
            'actualContainerDriverExit', 'actualContainerDriverCaptureExit', 'actualVetExit', 'actualVetCaptureExit',
        )
    ):
        raise ValueError('Required ordinary runtime and vet did not complete with exact accounting')
    return {'ordinary': str(ordinary), 'nativeCases': sorted(expected),
            'conditionalNotRun': result.get('conditionalNotRun', []), 'report': str(ordinary / 'report.json')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--filesystem', required=True, type=Path)
    parser.add_argument('--docker-socket', required=True, type=Path)
    parser.add_argument('--backend-inputs', required=True, type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    root = args.filesystem
    device, capacity = space.compact_filesystem(root)
    for value in (PROJECT, args.backend_inputs, args.docker_socket):
        space.contained(value, root, device)
        if '\n' in str(value) or '\r' in str(value):
            raise ValueError('Compact paths must not contain line breaks')
    if not 0 < args.backend_inputs.stat().st_size <= 1024**2:
        raise ValueError('Expected one bounded immutable backend-input manifest')
    if any(os.environ.get(name) for name in (
        'GIT_DIR', 'GIT_WORK_TREE', 'GIT_COMMON_DIR', 'GIT_INDEX_FILE',
        'GIT_OBJECT_DIRECTORY', 'GIT_ALTERNATE_OBJECT_DIRECTORIES',
    )):
        raise ValueError('Compact CI must use the dedicated checkout and its own Git metadata')
    if subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=all'], cwd=PROJECT).strip():
        raise ValueError('Run compact qualification from an exact clean Pluto checkout')
    git_dir = Path(subprocess.check_output(['git', 'rev-parse', '--absolute-git-dir'], cwd=PROJECT, text=True).strip())
    space.contained(git_dir, root, device)
    if (git_dir / 'objects/info/alternates').exists():
        raise ValueError('Compact checkout must own its Git objects on the capped filesystem')
    revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=PROJECT, text=True).strip()
    run_dir = Path(tempfile.mkdtemp(prefix='pluto-compact-', dir=root))
    env = dedicated_environment(root, args.docker_socket, run_dir, args.backend_inputs)
    os.environ.update(env)
    os.environ.pop('DOCKER_CONTEXT', None)
    os.environ.pop('BUILDX_BUILDER', None)
    docker = shutil.which('docker')
    if not docker:
        raise ValueError('Docker CLI is required')
    admission = space.admission(PROJECT, [run_dir, args.backend_inputs], docker=docker)
    engine = admission['diskBudget']['dockerEngine']
    if subprocess.check_output([docker, 'ps', '-aq'], env=env, text=True, timeout=15).strip():
        raise ValueError('Compact CI starts on a dedicated Docker daemon without other containers')
    paths = run_dir / 'prepared'
    reserve = run_dir / 'receipt-reserve'
    with reserve.open('xb') as handle:
        os.posix_fallocate(handle.fileno(), 0, 1024**2)
    samples = [space.measure(root, capacity)]
    stages = []
    stopped = threading.Event()

    def observe():
        while not stopped.wait(0.25):
            samples.append(space.measure(root, capacity))

    observer = threading.Thread(target=observe)

    def run(label, command, environment):
        print(f'Compact CI: {label}', flush=True)
        current = space.admission(PROJECT, [run_dir], docker=docker)
        if current['diskBudget']['dockerEngine'] != engine:
            raise ValueError('Compact Docker daemon identity changed')
        before = space.measure(root, capacity)
        exit_code = subprocess.run(command, cwd=PROJECT, env=environment, check=False).returncode
        after = space.measure(root, capacity)
        stages.append({'stage': label, 'exitCode': exit_code, 'before': before, 'after': after})
        if exit_code:
            raise ValueError(f'{label} failed with exit {exit_code}')

    receipt = {'schema': 'pluto.compact-local-ci.v1', 'revision': revision,
               'workflowJob': '.github/workflows/verify.yml:quality',
               'separateJobs': ['.github/workflows/verify.yml:telegram-distribution', '.github/workflows/release.yml'],
               'status': 'FAIL_OR_NOT_RUN', 'admission': admission['diskBudget']}
    observer.start()
    try:
        run('install pinned vulnerability checker', ['go', 'install', 'golang.org/x/vuln/cmd/govulncheck@v1.1.4'], env)
        run('Go vulnerability audit', [str(Path(env['GOBIN']) / 'govulncheck'), './...'], env)
        for test in ('test-go-ci-report.py', 'test-go-ci-dispatch.py', 'test-container-ci-accounting.py',
                     'test-worktree-source.py', 'test-native-ci-space.py'):
            run(test, [sys.executable, '-I', '-B', f'scripts/{test}'], env)
        run('native container disk guard', ['bash', 'scripts/native-fixture/test-retained-space.sh'], env)
        run('native producer runner accounting', ['node', '--test', 'scripts/native-fixture/bulk/producer-running.test.mjs'], env)
        run('prepare native artifacts', ['bash', 'scripts/prepare-c01-ci.sh', str(paths)], env)
        env.update(read_prepared_environment(paths / 'c01.env', root, device))
        run('all native producers and complete ordinary runtime', ['bash', 'scripts/run-go-ci.sh'], env)
        receipt['ci'] = validate_ci_evidence(Path(env['PLUTO_GO_CI_EVIDENCE_DIR']))
        for script in ('packaging/bootstrap.sh', 'packaging/install-telegram.sh'):
            run(script + ' syntax', ['sh', '-n', script], env)
        run('known problem gate tests', [sys.executable, '-B', 'scripts/test-known-problems-gate.py'], env)
        run('release and runtime contracts', ['node', '--test', 'scripts/verify-release.test.mjs', 'scripts/runtime-notices.test.mjs',
                                             'scripts/runtime-contract.test.mjs'], env)
        run('isolated bootstrap regressions', [docker, 'run', '--rm', '--env', 'PLUTO_BOOTSTRAP_FIXTURE=1',
            '-v', f'{PROJECT}:/workspace:ro', '-w', '/workspace', 'node:24-bookworm', 'node', '--test',
            '--test-concurrency=1', 'scripts/bootstrap.test.mjs', 'scripts/bootstrap-contract.test.mjs'], env)
        run('Part 12 structure', [sys.executable, '-B', 'scripts/known-problems-gate.py', '--phase', 'structure'], env)
        receipt['status'] = 'PASS_COMPACT_LOCAL_NATIVE_AND_ORDINARY_CI'
        return 0
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        receipt['error'] = str(error)
        print(receipt['error'], file=sys.stderr)
        return 1
    finally:
        stopped.set()
        observer.join()
        samples.append(space.measure(root, capacity))
        reserve.unlink()
        receipt.update(stages=stages,sampleCount=len(samples),
                       sampledPeakUsedBytes=max(item['usedBytes'] for item in samples),
                       sampledMinimumAvailableBytes=min(item['availableBytes'] for item in samples))
        proof = run_dir / 'compact-ci.json'
        proof.write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf-8')
        print('Compact CI receipt: ' + str(proof), flush=True)


if __name__ == '__main__':
    raise SystemExit(main())

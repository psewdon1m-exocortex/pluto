"""Enforce and measure the opt-in Pluto native CI disk budget."""
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import time


GIB = 2**30
COMPACT_BYTES = 10 * GIB
COMPACT_HEADROOM_BYTES = GIB // 2
WORK_PATH_VARS = (
    'TMPDIR', 'GOCACHE', 'GOMODCACHE', 'GOTMPDIR', 'GOPATH', 'GOBIN',
    'DOCKER_CONFIG', 'XDG_CACHE_HOME', 'PLUTO_GO_CI_EVIDENCE_DIR', 'PLUTO_GO_CI_BULK_PRIVATE_BASE',
)


def read_mountinfo():
    return Path('/proc/self/mountinfo').read_text()


def mount_path(field):
    return re.sub(r'\\([0-7]{3})', lambda match: chr(int(match[1], 8)), field)


def device_capacity(device):
    major, minor = os.major(device), os.minor(device)
    return int(Path(f'/sys/dev/block/{major}:{minor}/size').read_text().strip()) * 512


def compact_filesystem(root):
    if sys.platform != 'linux' or not root.is_absolute() or root.resolve(strict=True) != root:
        raise ValueError('Compact CI requires a real absolute Linux mount')
    device = root.stat().st_dev
    expected = f'{os.major(device)}:{os.minor(device)}'
    matches = []
    for line in read_mountinfo().splitlines():
        left, right = line.split(' - ', 1)
        fields = left.split()
        if mount_path(fields[4]) == str(root):
            matches.append((fields[2], mount_path(fields[3]), right.split()[0]))
    if len(matches) != 1 or matches[0] not in ((expected, '/', 'ext4'), (expected, '/', 'xfs')):
        raise ValueError('Compact CI needs its own ext4 or XFS block-device filesystem, not a directory or bind mount')
    for line in read_mountinfo().splitlines():
        left, _right = line.split(' - ', 1)
        point = Path(mount_path(left.split()[4]))
        if root in point.parents:
            raise ValueError(f'Additional mount can place compact CI writes outside the disk budget: {point}')
    capacity = device_capacity(device)
    if not 0 < capacity <= COMPACT_BYTES:
        raise ValueError('Compact CI requires a block device no larger than ten GiB')
    return device, capacity


def contained(path, root, device):
    path = Path(path)
    if not path.is_absolute():
        raise ValueError(f'Compact CI path must be absolute: {path}')
    resolved = path.resolve(strict=True)
    if not resolved.is_relative_to(root) or resolved.stat().st_dev != device:
        raise ValueError(f'Compact CI path is outside the capped filesystem: {path}')
    return resolved


def measure(root, capacity):
    view = os.statvfs(root)
    unit = view.f_frsize
    return {
        'timestampNs': time.time_ns(),
        'blockDeviceBytes': capacity,
        'filesystemBytes': view.f_blocks * unit,
        'usedBytes': (view.f_blocks - view.f_bfree) * unit,
        'availableBytes': view.f_bavail * unit,
    }


def compact_docker(root, device, docker, selected_host):
    host = os.environ.get('DOCKER_HOST', '')
    if not host.startswith('unix:///') or (selected_host and selected_host != host):
        raise ValueError('Compact CI requires a dedicated local Docker socket')
    if os.environ.get('DOCKER_CONTEXT') or os.environ.get('BUILDX_BUILDER') or os.environ.get('DOCKER_BUILDKIT') != '0':
        raise ValueError('Compact CI uses the dedicated Docker engine and its in-engine builder')
    endpoint = Path(host.removeprefix('unix://'))
    resolved = contained(endpoint, root, device)
    if endpoint != resolved or not stat.S_ISSOCK(resolved.stat().st_mode):
        raise ValueError('Compact Docker endpoint must be a real Unix socket in the capped filesystem')
    result = subprocess.check_output([docker, '--host', host, 'info', '--format', '{{json .}}'], text=True, timeout=15)
    info = json.loads(result)
    if info.get('OSType') != 'linux' or info.get('Driver') != 'overlay2':
        raise ValueError('Compact CI requires classic Linux overlay2 with engine-owned layers')
    engine_root = contained(info['DockerRootDir'], root, device)
    if engine_root == root:
        raise ValueError('Use a separate Docker data directory on the compact filesystem')
    return engine_root, info['ID']


def admission(project, paths, *, docker=None, selected_host=None):
    root_value = os.environ.get('PLUTO_GO_CI_COMPACT_ROOT')
    if not root_value:
        available = min(shutil.disk_usage(path).free for path in paths)
        if available < 85 * GIB:
            raise ValueError('Native CI requires 85 GiB free disk in the standard profile')
        return {'diskGiB': available / GIB}

    root = Path(root_value)
    device, capacity = compact_filesystem(root)
    contained(project, root, device)
    sources = [*paths, *(os.environ.get(name, '') for name in WORK_PATH_VARS)]
    for source in sources:
        contained(source, root, device)
    engine_root, engine_id = compact_docker(root, device, docker or 'docker', selected_host)
    snapshot = measure(root, capacity)
    if snapshot['availableBytes'] < COMPACT_HEADROOM_BYTES:
        raise ValueError('Compact CI has less than 512 MiB workspace headroom')
    snapshot.update(profile='compact-10gib', filesystemDevice=device,
                    dockerRoot=str(engine_root), dockerEngine=engine_id)
    return {'diskGiB': snapshot['availableBytes'] / GIB, 'diskBudget': snapshot}

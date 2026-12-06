"""Regression coverage for the opt-in native CI disk boundary."""
import importlib.util
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location('native_ci_space', Path(__file__).with_name('native_ci_space.py'))
space = importlib.util.module_from_spec(spec)
spec.loader.exec_module(space)
scope_spec = importlib.util.spec_from_file_location('native_ci_producer', Path(__file__).with_name('run-c01-ci.py'))
scope = importlib.util.module_from_spec(scope_spec)
scope_spec.loader.exec_module(scope)


class DiskAdmission(unittest.TestCase):
    @patch.dict(os.environ, {}, clear=True)
    def test_standard_admission_retains_the_85_gib_threshold(self):
        with patch.object(space.shutil, 'disk_usage', return_value=SimpleNamespace(free=84 * space.GIB)):
            with self.assertRaisesRegex(ValueError, '85 GiB'):
                space.admission(Path('.'), (Path('.'),))
        with patch.object(space.shutil, 'disk_usage', return_value=SimpleNamespace(free=85 * space.GIB)):
            self.assertEqual(space.admission(Path('.'), (Path('.'),)), {'diskGiB': 85})

    def test_sibling_path_cannot_be_counted_as_compact_storage(self):
        with tempfile.TemporaryDirectory() as parent:
            base = Path(parent)
            root = base / 'budget'
            root.mkdir()
            external = base / 'external'
            external.mkdir()
            with self.assertRaisesRegex(ValueError, 'outside the capped filesystem'):
                space.contained(external, root, root.stat().st_dev)

    def test_mock_mount_rejects_uncapped_or_subtree_filesystems(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            base = f'23 21 7:1 / {root} rw - ext4 /dev/loop1 rw'
            with (
                patch.object(space.sys, 'platform', 'linux'),
                patch.object(space.os, 'major', return_value=7, create=True),
                patch.object(space.os, 'minor', return_value=1, create=True),
                patch.object(space, 'read_mountinfo', return_value=base),
            ):
                with patch.object(space, 'device_capacity', return_value=11 * space.GIB):
                    with self.assertRaisesRegex(ValueError, 'no larger than ten GiB'):
                        space.compact_filesystem(root)
                with patch.object(space, 'device_capacity', return_value=space.COMPACT_BYTES):
                    self.assertEqual(space.compact_filesystem(root)[1], space.COMPACT_BYTES)
            with (
                patch.object(space.sys, 'platform', 'linux'),
                patch.object(space.os, 'major', return_value=7, create=True),
                patch.object(space.os, 'minor', return_value=1, create=True),
                patch.object(space, 'read_mountinfo', return_value=base.replace('7:1 / ', '7:1 /subtree ', 1)),
            ):
                with self.assertRaisesRegex(ValueError, 'not a directory or bind mount'):
                    space.compact_filesystem(root)

    @patch.dict(os.environ, {'DOCKER_HOST': 'unix:///private/docker.sock', 'DOCKER_BUILDKIT': '0'}, clear=True)
    def test_compact_cannot_switch_to_a_shared_docker_endpoint(self):
        with self.assertRaisesRegex(ValueError, 'dedicated local Docker socket'):
            space.compact_docker(Path('.'), 1, 'docker', 'unix:///var/run/docker.sock')

    @patch.dict(os.environ, {'DOCKER_HOST': 'unix:///private/docker.sock', 'DOCKER_BUILDKIT': '1'}, clear=True)
    def test_compact_rejects_an_unconfined_builder(self):
        with self.assertRaisesRegex(ValueError, 'in-engine builder'):
            space.compact_docker(Path('.'), 1, 'docker', None)

    @patch.dict(os.environ, {'PLUTO_GO_CI_DISK_PROFILE': 'compact-10gib'}, clear=True)
    def test_only_host_admission_can_set_container_profile(self):
        self.assertEqual(scope.native_disk_env_args({'diskGiB': 85}), [])
        proof = {'diskBudget': {'profile': 'compact-10gib', 'filesystemDevice': 1793}}
        self.assertEqual(scope.native_disk_env_args(proof),
                         ['--env', 'PLUTO_GO_CI_DISK_PROFILE=compact-10gib',
                          '--env', 'PLUTO_GO_CI_DISK_DEVICE=1793'])


if __name__ == '__main__':
    unittest.main()

import re
import unittest
from importlib.metadata import version
from pathlib import Path


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
MINIMUM_SAFE_FLASK = (3, 1, 3)


def release_tuple(distribution_version):
    match = re.match(r'^(\d+)\.(\d+)\.(\d+)', distribution_version)
    if not match:
        raise AssertionError(f'Unrecognized release version: {distribution_version}')
    return tuple(int(part) for part in match.groups())


class DependencyPolicyTests(unittest.TestCase):
    def test_flask_manifest_and_runtime_exclude_vulnerable_releases(self):
        requirements = (REPOSITORY_ROOT / 'requirements.txt').read_text(
            encoding='utf-8'
        ).splitlines()

        self.assertIn('Flask>=3.1.3,<4', requirements)
        installed = release_tuple(version('Flask'))
        self.assertGreaterEqual(installed, MINIMUM_SAFE_FLASK)
        self.assertLess(installed, (4, 0, 0))


if __name__ == '__main__':
    unittest.main()

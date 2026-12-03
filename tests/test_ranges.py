import unittest
import subprocess
from src.normalization.ranges import affected_set, gitlab_affected, jaccard, npm_satisfies, osv_set, pypi_satisfies


class RangeTests(unittest.TestCase):
    def test_jaccard_identical_and_partial(self):
        self.assertEqual(jaccard({"1", "2"}, {"1", "2"})["jaccard_distance"], 0)
        self.assertAlmostEqual(jaccard({"1", "2"}, {"2", "3"})["jaccard_distance"], 2/3)

    def test_jaccard_empty_cases(self):
        self.assertFalse(jaccard(set(), set())["comparable"])
        self.assertEqual(jaccard(set(), {"1"})["jaccard_distance"], 1)

    def test_pep440_boundaries(self):
        self.assertTrue(pypi_satisfies("1.2", ">=1.2,<2"))
        self.assertFalse(pypi_satisfies("2.0", ">=1.2,<2"))
        self.assertTrue(pypi_satisfies("1.4.1", "~=1.4"))
        self.assertTrue(pypi_satisfies("1.2rc1", ">=1.2rc1,<2"))
        self.assertFalse(pypi_satisfies("1.2rc1", ">=1.2,<2"))
        self.assertTrue(pypi_satisfies("1.2.9", "==1.2.*"))
        self.assertFalse(pypi_satisfies("1.3.0", "==1.2.*"))
        self.assertTrue(pypi_satisfies("1!2.0+abc", ">=1!2.0"))
        self.assertTrue(pypi_satisfies("1.2.post1", ">=1.2"))

    def test_npm_semver_boundaries(self):
        try:
            subprocess.run(["node", "-e", "require('semver')"], check=True, capture_output=True)
        except (FileNotFoundError, subprocess.CalledProcessError):
            self.skipTest("Node.js node-semver is not installed in this environment")
        self.assertTrue(npm_satisfies("1.4.3", "^1.2.0"))
        self.assertFalse(npm_satisfies("2.0.0", "^1.2.0"))
        self.assertTrue(npm_satisfies("1.2.1", ">1.2.0 <=1.2.1"))
        self.assertFalse(npm_satisfies("1.3.0-beta.1", "^1.2.0"))
        self.assertTrue(npm_satisfies("1.3.0-beta.1", ">=1.3.0-beta.0 <1.3.0"))
        self.assertTrue(npm_satisfies("1.8.0", "1.2 - 2.x"))
        self.assertTrue(npm_satisfies("1.2.9", "~1.2.3"))
        self.assertTrue(npm_satisfies("1.2.7", "1.2.x"))

    def test_osv_and_gitlab_ranges(self):
        osv={"affected":[{"versions":[],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.2.0"}]}]}]}
        self.assertEqual(osv_set(osv,["1.0.0","1.1.9","1.2.0"],"npm")[0],{"1.0.0","1.1.9"})
        py={"affected":[{"versions":[],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.2"}]}]}]}
        self.assertEqual(osv_set(py,["1.0","1.1.9","1.2"],"PyPI")[0],{"1.0","1.1.9"})
        self.assertTrue(gitlab_affected("1.3.0","npm",">=1.0.0, <2.0.0"))
        self.assertFalse(gitlab_affected("2.0.0","npm",">=1.0.0, <2.0.0"))
        self.assertTrue(gitlab_affected("1.2.0","PyPI",">=1.0, <2"))
        self.assertTrue(gitlab_affected("3.2.1","PyPI",">=3.0.0,<=3.0.17||>=3.2.0,<=3.2.17"))
        self.assertFalse(gitlab_affected("3.1.0","PyPI",">=3.0.0,<=3.0.17||>=3.2.0,<=3.2.17"))
        mixed={"affected":[{"versions":[],"ranges":[{"type":"GIT","events":[{"introduced":"abc"}]},{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.2"}]}]}]}
        self.assertEqual(osv_set(mixed,["1.0","1.2"],"PyPI")[0],{"1.0"})


if __name__ == "__main__": unittest.main()

"""Run with python3 scripts/tests/installer_architectures.py (no installation)."""
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MATRIX = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
ASSETS = set(re.findall(r"^\s*release_name: (\S+)", MATRIX, re.MULTILINE))
POWERSHELL = shutil.which("pwsh") or shutil.which("powershell")


def selector(script, declaration):
    source = (ROOT / "scripts" / script).read_text(encoding="utf-8")
    start = source.index(declaration)
    # The selector has an unindented closing brace; don't run the installer.
    return source[start:source.index("\n}", start) + 2]


class InstallerArchitectures(unittest.TestCase):
    def test_linux_assets(self):
        fallback = 'ELF_DATA="$2"; od() { printf "%s\\n" "$ELF_DATA"; }; release_arch "$1"'
        script = selector("install.sh", "release_arch() {") + "\n" + fallback
        cases = [
            ("x86_64", "", "amd64"), ("aarch64", "", "arm64"), ("arm64", "", "arm64"),
            ("i386", "", "386"), ("i686", "", "386"), ("armv7l", "", "armv7"),
            ("riscv64", "", "riscv64"), ("mipsel", "", "mipsle"),
            ("mips", "   1", "mipsle"), ("mips", "   2", None), ("mips", "", None),
            ("armv6l", "", None), ("s390x", "", None),
        ]
        for machine, elf_data, expected in cases:
            with self.subTest(machine=machine, elf_data=elf_data):
                run = subprocess.run(
                    ["bash", "-c", script, "test", machine, elf_data],
                    capture_output=True, text=True,
                )
                if expected is None:
                    self.assertNotEqual(run.returncode, 0)
                    self.assertFalse(run.stdout)
                else:
                    self.assertEqual(run.returncode, 0, run.stderr)
                    self.assertEqual(run.stdout.strip(), expected)
                    self.assertIn(f"ostp-linux-{expected}.tar.gz", ASSETS)

    @unittest.skipUnless(POWERSHELL, "requires PowerShell")
    def test_windows_assets(self):
        select = selector("install.ps1", "function Get-ReleaseArchitecture(")
        cases = [
            ("AMD64", "", "amd64"), ("ARM64", "", "arm64"), ("x86", "", "386"),
            ("x86", "AMD64", "amd64"), ("x86", "ARM64", "arm64"),
            ("AMD64", "ARM64", "arm64"), ("IA64", "", None), ("", "", None),
        ]
        for process, native, expected in cases:
            with self.subTest(process=process, native=native):
                script = select + f"\nGet-ReleaseArchitecture '{process}' '{native}'"
                run = subprocess.run(
                    [POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", script],
                    capture_output=True, text=True,
                )
                if expected is None:
                    self.assertNotEqual(run.returncode, 0)
                    self.assertFalse(run.stdout)
                else:
                    self.assertEqual(run.returncode, 0, run.stderr)
                    self.assertEqual(run.stdout.strip(), expected)
                    self.assertIn(f"ostp-windows-{expected}.zip", ASSETS)


if __name__ == "__main__":
    unittest.main()

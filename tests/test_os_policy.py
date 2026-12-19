import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_os_build_policy_check_passes():
    result = subprocess.run(
        [str(ROOT / "os-build" / "verify-image.sh"), "--policy"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "policy check PASS" in result.stdout


def test_packages_list_omits_network_stack():
    text = (ROOT / "os-build" / "packages.list").read_text(encoding="utf-8")
    for forbidden in ("network-manager", "wpasupplicant", "openssh-server", "bluez"):
        assert forbidden not in text

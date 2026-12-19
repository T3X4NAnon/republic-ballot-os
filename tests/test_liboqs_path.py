import os
from pathlib import Path

import pytest

from crypto import liboqs


def test_find_library_loads_trusted_system_path():
    path = Path(liboqs._find_library())
    assert path.is_file()
    assert liboqs._is_trusted_library(path)


def test_rbo_liboqs_path_rejects_untrusted_override(tmp_path, monkeypatch):
    fake = tmp_path / "liboqs.so"
    fake.write_bytes(b"not-a-real-library")
    monkeypatch.setenv("RBO_LIBOQS_PATH", str(fake))
    monkeypatch.delenv("RBO_LIBOQS_ALLOW_DEV_PATH", raising=False)
    with pytest.raises(liboqs.LiboqsError, match="trusted"):
        liboqs._find_library()


def test_rbo_liboqs_path_dev_opt_in_allows_explicit_file(tmp_path, monkeypatch):
    fake = tmp_path / "liboqs.so"
    fake.write_bytes(b"not-a-real-library")
    monkeypatch.setenv("RBO_LIBOQS_PATH", str(fake))
    monkeypatch.setenv("RBO_LIBOQS_ALLOW_DEV_PATH", "1")
    assert Path(liboqs._find_library()) == fake.resolve()


def test_find_library_does_not_probe_with_cdll(monkeypatch):
    calls = {"count": 0}
    real_cdll = liboqs.ctypes.CDLL

    def tracking_cdll(path, *args, **kwargs):
        calls["count"] += 1
        return real_cdll(path, *args, **kwargs)

    monkeypatch.setattr(liboqs.ctypes, "CDLL", tracking_cdll)
    liboqs._find_library()
    assert calls["count"] == 0
    assert os.environ.get("RBO_LIBOQS_PATH", "") == ""

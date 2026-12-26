"""Tests for scripts/zef_fetch_model.py. No network: requests.get is replaced."""

import hashlib

import pytest
import requests

from scripts import zef_fetch_model

GOOD = b"model bytes"
GOOD_SHA = hashlib.sha256(GOOD).hexdigest()


class _Response:
    def __init__(self, body=b"", error=None):
        self.body, self.error = body, error

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def raise_for_status(self):
        if self.error:
            raise self.error

    def iter_content(self, size):
        yield self.body


@pytest.fixture
def model_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(zef_fetch_model, "MODEL_DIR", tmp_path)
    return tmp_path


def _serve(monkeypatch, response):
    calls = []

    def get(url, **kwargs):
        calls.append(url)
        return response
    monkeypatch.setattr(zef_fetch_model.requests, "get", get)
    return calls


def test_downloads_and_keeps_a_file_that_matches(model_dir, monkeypatch):
    calls = _serve(monkeypatch, _Response(GOOD))
    assert zef_fetch_model.fetch("model.onnx", "onnx/model.onnx", GOOD_SHA) is True
    assert (model_dir / "model.onnx").read_bytes() == GOOD
    assert calls and calls[0].endswith("/onnx/model.onnx")
    assert not list(model_dir.glob("*.part"))


def test_present_file_is_not_downloaded_again(model_dir, monkeypatch):
    (model_dir / "model.onnx").write_bytes(GOOD)
    calls = _serve(monkeypatch, _Response(GOOD))
    assert zef_fetch_model.fetch("model.onnx", "onnx/model.onnx", GOOD_SHA) is True
    assert calls == []


def test_file_with_wrong_checksum_is_deleted(model_dir, monkeypatch):
    _serve(monkeypatch, _Response(b"tampered"))
    assert zef_fetch_model.fetch("model.onnx", "onnx/model.onnx", GOOD_SHA) is False
    assert list(model_dir.iterdir()) == []


def test_failed_download_leaves_nothing(model_dir, monkeypatch, capsys):
    _serve(monkeypatch, _Response(error=requests.HTTPError("404")))
    assert zef_fetch_model.fetch("model.onnx", "onnx/model.onnx", GOOD_SHA) is False
    assert list(model_dir.iterdir()) == []
    assert "download failed" in capsys.readouterr().out


def test_main_exit_code(model_dir, monkeypatch):
    files = {"a.onnx": ("a.onnx", GOOD_SHA), "b.json": ("b.json", GOOD_SHA)}
    monkeypatch.setattr(zef_fetch_model, "MODEL_FILES", files)
    _serve(monkeypatch, _Response(GOOD))
    assert zef_fetch_model.main() == 0
    monkeypatch.setattr(zef_fetch_model, "MODEL_FILES",
                        {**files, "c.json": ("c.json", "0" * 64)})
    assert zef_fetch_model.main() == 1

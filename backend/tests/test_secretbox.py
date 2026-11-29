import base64
from pathlib import Path

import pytest

from app.core.config import ConfigError
from app.core.secretbox import SecretBox, SecretBoxError, generate_key_text, load_secretbox


@pytest.fixture
def box(tmp_path: Path) -> SecretBox:
    path = tmp_path / "master.key"
    path.write_text(generate_key_text(), encoding="ascii")
    return load_secretbox(path)


def test_roundtrip(box: SecretBox) -> None:
    token = box.encrypt(b"-----BEGIN PRIVATE KEY-----", context="ctx")
    assert b"PRIVATE KEY" not in token.encode()
    assert box.decrypt(token, context="ctx") == b"-----BEGIN PRIVATE KEY-----"


def test_nonces_differ(box: SecretBox) -> None:
    assert box.encrypt(b"x", context="c") != box.encrypt(b"x", context="c")


def test_wrong_context_fails(box: SecretBox) -> None:
    token = box.encrypt(b"secret", context="ca-key")
    with pytest.raises(SecretBoxError):
        box.decrypt(token, context="ssh-key")


def test_tampering_fails(box: SecretBox) -> None:
    version, kid, nonce, ct = box.encrypt(b"secret", context="c").split(":")
    raw = bytearray(base64.b64decode(ct))
    raw[0] ^= 1
    with pytest.raises(SecretBoxError):
        box.decrypt(":".join((version, kid, nonce, base64.b64encode(raw).decode())), context="c")


def test_other_key_detected(box: SecretBox, tmp_path: Path) -> None:
    other_path = tmp_path / "other.key"
    other_path.write_text(generate_key_text(), encoding="ascii")
    other = load_secretbox(other_path)
    with pytest.raises(SecretBoxError, match="different master key"):
        other.decrypt(box.encrypt(b"secret", context="c"), context="c")


def test_malformed_ciphertext(box: SecretBox) -> None:
    with pytest.raises(SecretBoxError):
        box.decrypt("garbage", context="c")


def test_key_never_in_repr(box: SecretBox) -> None:
    assert base64.b64encode(box.key).decode() not in repr(box)
    assert "key_id" in repr(box)


def test_missing_key_file_is_config_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="gen-master-key"):
        load_secretbox(tmp_path / "nope.key")


@pytest.mark.parametrize("content", ["not base64 !!!", base64.b64encode(b"short").decode()])
def test_bad_key_file_is_config_error(tmp_path: Path, content: str) -> None:
    path = tmp_path / "bad.key"
    path.write_text(content, encoding="ascii")
    with pytest.raises(ConfigError):
        load_secretbox(path)

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

from securecfg.manager import SecureConfigManager


def _set_test_key_file(tmp_path: Path) -> Path:
    key_file = tmp_path / "keys.json"
    os.environ["SECURECFG_KEY_FILE"] = str(key_file)
    return key_file


def test_python_roundtrip_encrypt_decrypt(tmp_path: Path) -> None:
    _set_test_key_file(tmp_path)

    env_file = tmp_path / ".env"
    enc_file = tmp_path / ".env.enc.json"
    dec_file = tmp_path / ".env.dec"
    env_file.write_text("API_KEY=abc123\nDEBUG=false\n", encoding="utf-8")

    mgr = SecureConfigManager("software")
    mgr.init_key("k-test")
    mgr.encrypt_env_file(str(env_file), str(enc_file))
    mgr.decrypt_env_file(str(enc_file), str(dec_file))

    assert env_file.read_bytes() == dec_file.read_bytes()


def test_key_rotation(tmp_path: Path) -> None:
    _set_test_key_file(tmp_path)

    env_file = tmp_path / ".env"
    enc_file = tmp_path / ".env.enc.json"
    dec_file = tmp_path / ".env.dec"
    env_file.write_text("DB_PASS=supersecret\n", encoding="utf-8")

    mgr = SecureConfigManager("software")
    mgr.init_key("k-old")
    mgr.encrypt_env_file(str(env_file), str(enc_file))

    new_key = mgr.rotate_key(str(enc_file), str(enc_file), "k-new")
    assert new_key == "k-new"

    envelope = json.loads(enc_file.read_text(encoding="utf-8"))
    assert envelope["key_id"] == "k-new"

    mgr.decrypt_env_file(str(enc_file), str(dec_file))
    assert dec_file.read_text(encoding="utf-8") == "DB_PASS=supersecret\n"


def test_python_js_interop(tmp_path: Path) -> None:
    node = shutil.which("node")
    if node is None:
        return

    _set_test_key_file(tmp_path)
    mgr = SecureConfigManager("software")
    mgr.init_key("k-interop")

    js_dir = Path(__file__).resolve().parents[1] / "sdk" / "js"

    # JS encrypt -> Python decrypt
    js_encrypt = subprocess.run(
        [node, "test.js", "encrypt"],
        cwd=js_dir,
        env={**os.environ, "SECURECFG_KEY_FILE": str(tmp_path / "keys.json")},
        capture_output=True,
        text=True,
        check=True,
    )
    envelope = json.loads(js_encrypt.stdout)
    enc_file = tmp_path / "interop.enc.json"
    dec_file = tmp_path / "interop.dec"
    enc_file.write_text(json.dumps(envelope), encoding="utf-8")
    mgr.decrypt_env_file(str(enc_file), str(dec_file))
    assert dec_file.read_text(encoding="utf-8") == "FROM_JS=yes\n"

    # Python encrypt -> JS decrypt
    py_env = tmp_path / "python.env"
    py_enc = tmp_path / "python.enc.json"
    py_env.write_text("FROM_PYTHON=yes\n", encoding="utf-8")
    mgr.encrypt_env_file(str(py_env), str(py_enc))

    js_decrypt = subprocess.run(
        [node, "test.js", "decrypt", str(py_enc)],
        cwd=js_dir,
        env={**os.environ, "SECURECFG_KEY_FILE": str(tmp_path / "keys.json")},
        capture_output=True,
        text=True,
        check=True,
    )
    assert js_decrypt.stdout.strip() == "FROM_PYTHON=yes"


def test_policy_deny_old_key_decrypt(tmp_path: Path) -> None:
    _set_test_key_file(tmp_path)

    env_file = tmp_path / ".env"
    enc_file = tmp_path / ".env.enc.json"
    dec_file = tmp_path / ".env.dec"
    env_file.write_text("TOKEN=abc\n", encoding="utf-8")

    mgr = SecureConfigManager("software")
    mgr.init_key("k-old")
    mgr.encrypt_env_file(str(env_file), str(enc_file))
    mgr.init_key("k-new")

    os.environ["SECURECFG_DENY_OLD_KEY_DECRYPT"] = "true"
    try:
        try:
            mgr.decrypt_env_file(str(enc_file), str(dec_file))
            assert False, "Expected policy denial"
        except ValueError as exc:
            assert "Decrypt denied by policy" in str(exc)
    finally:
        os.environ.pop("SECURECFG_DENY_OLD_KEY_DECRYPT", None)


def test_policy_key_max_age_blocks_encrypt(tmp_path: Path) -> None:
    key_file = _set_test_key_file(tmp_path)

    env_file = tmp_path / ".env"
    enc_file = tmp_path / ".env.enc.json"
    env_file.write_text("A=1\n", encoding="utf-8")

    mgr = SecureConfigManager("software")
    mgr.init_key("k-aged")

    key_data = json.loads(key_file.read_text(encoding="utf-8"))
    key_data["keys"]["k-aged"]["created_at"] = "2000-01-01T00:00:00Z"
    key_file.write_text(json.dumps(key_data), encoding="utf-8")

    os.environ["SECURECFG_KEY_MAX_AGE_DAYS"] = "30"
    try:
        try:
            mgr.encrypt_env_file(str(env_file), str(enc_file))
            assert False, "Expected max age policy denial"
        except ValueError as exc:
            assert "older than policy" in str(exc)
    finally:
        os.environ.pop("SECURECFG_KEY_MAX_AGE_DAYS", None)


def test_policy_status_ok(tmp_path: Path) -> None:
    _set_test_key_file(tmp_path)
    mgr = SecureConfigManager("software")
    mgr.init_key("k-policy")

    status = mgr.get_policy_status()
    assert status["status"] == "ok"
    assert status["active_key_id"] == "k-policy"


def test_cli_policy_check_fail_exit(tmp_path: Path) -> None:
    key_file = _set_test_key_file(tmp_path)
    mgr = SecureConfigManager("software")
    mgr.init_key("k-policy-old")

    key_data = json.loads(key_file.read_text(encoding="utf-8"))
    key_data["keys"]["k-policy-old"]["created_at"] = "2000-01-01T00:00:00Z"
    key_file.write_text(json.dumps(key_data), encoding="utf-8")

    env = {**os.environ, "SECURECFG_KEY_MAX_AGE_DAYS": "30", "SECURECFG_KEY_FILE": str(key_file)}
    proc = subprocess.run(
        ["/home/projects/.venv/bin/python", "-m", "securecfg.cli", "policy-check", "--provider", "software"],
        cwd=Path(__file__).resolve().parents[1],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 3
    assert "Policy status: fail" in proc.stdout

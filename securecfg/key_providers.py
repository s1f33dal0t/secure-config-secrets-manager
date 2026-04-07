from __future__ import annotations

import base64
import json
import os
import secrets
import shlex
import subprocess
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .crypto import normalize_key_material


@dataclass
class KeyRecord:
    key_id: str
    created_at: str


class KeyProvider(ABC):
    @abstractmethod
    def generate_key(self, key_id: str) -> None:
        raise NotImplementedError

    @abstractmethod
    def get_key(self, key_id: str) -> bytes:
        raise NotImplementedError

    @abstractmethod
    def list_keys(self) -> list[KeyRecord]:
        raise NotImplementedError

    @abstractmethod
    def get_active_key_id(self) -> str:
        raise NotImplementedError

    @abstractmethod
    def set_active_key(self, key_id: str) -> None:
        raise NotImplementedError


class SoftwareKeyProvider(KeyProvider):
    def __init__(self, key_file: str | None = None) -> None:
        default_path = Path.home() / ".securecfg" / "keys.json"
        self.key_file = Path(key_file or os.environ.get("SECURECFG_KEY_FILE", str(default_path)))
        self.key_file.parent.mkdir(parents=True, exist_ok=True)
        if not self.key_file.exists():
            self._write_json({"active": None, "keys": {}})

    def _read_json(self) -> dict[str, Any]:
        return json.loads(self.key_file.read_text(encoding="utf-8"))

    def _write_json(self, data: dict[str, Any]) -> None:
        self.key_file.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
        try:
            os.chmod(self.key_file, 0o600)
        except OSError:
            pass

    def generate_key(self, key_id: str) -> None:
        data = self._read_json()
        if key_id in data["keys"]:
            raise ValueError(f"Key already exists: {key_id}")

        data["keys"][key_id] = {
            "material_b64": base64.b64encode(secrets.token_bytes(32)).decode("ascii"),
            "created_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }
        if not data["active"]:
            data["active"] = key_id
        self._write_json(data)

    def get_key(self, key_id: str) -> bytes:
        data = self._read_json()
        if key_id not in data["keys"]:
            raise KeyError(f"Unknown key id: {key_id}")
        raw = base64.b64decode(data["keys"][key_id]["material_b64"])
        return normalize_key_material(raw)

    def list_keys(self) -> list[KeyRecord]:
        data = self._read_json()
        items: list[KeyRecord] = []
        for key_id, item in data["keys"].items():
            items.append(KeyRecord(key_id=key_id, created_at=str(item.get("created_at", ""))))
        return sorted(items, key=lambda x: x.key_id)

    def get_active_key_id(self) -> str:
        data = self._read_json()
        active = data.get("active")
        if not active:
            raise ValueError("No active key configured. Run init-key first.")
        return str(active)

    def set_active_key(self, key_id: str) -> None:
        data = self._read_json()
        if key_id not in data["keys"]:
            raise KeyError(f"Unknown key id: {key_id}")
        data["active"] = key_id
        self._write_json(data)


class CommandKeyProvider(KeyProvider):
    def __init__(self, command_env_var: str) -> None:
        self.command_env_var = command_env_var

    def _read_command_key(self) -> bytes:
        command = os.environ.get(self.command_env_var)
        if not command:
            raise ValueError(f"Missing required environment variable: {self.command_env_var}")

        args = shlex.split(command)
        completed = subprocess.run(args, capture_output=True, text=True, check=True)
        output = completed.stdout.strip()
        if not output:
            raise ValueError(f"Command returned empty key material: {self.command_env_var}")

        raw: bytes
        try:
            raw = bytes.fromhex(output)
        except ValueError:
            try:
                raw = base64.b64decode(output)
            except Exception:
                raw = output.encode("utf-8")

        return normalize_key_material(raw)

    def generate_key(self, key_id: str) -> None:
        raise NotImplementedError("Hardware-backed provider manages keys externally.")

    def get_key(self, key_id: str) -> bytes:
        return self._read_command_key()

    def list_keys(self) -> list[KeyRecord]:
        return [KeyRecord(key_id="external", created_at="external")]

    def get_active_key_id(self) -> str:
        return "external"

    def set_active_key(self, key_id: str) -> None:
        if key_id != "external":
            raise ValueError("Only 'external' is supported for command-backed providers.")


class TPMKeyProvider(KeyProvider):
    def __init__(self) -> None:
        self.command_fallback = CommandKeyProvider("SECURECFG_TPM_COMMAND")

    def _read_tpm_key_material(self) -> bytes:
        # Preferred direct integration via tpm2-pytss if installed.
        try:
            from tpm2_pytss import ESYS_TR, ESAPI, TPM2B_DATA  # type: ignore

            handle_str = os.environ.get("SECURECFG_TPM_KEY_HANDLE", "0x81010002")
            handle = int(handle_str, 0)

            with ESAPI() as esys:
                obj = ESYS_TR(handle)
                unsealed = esys.Unseal(obj)
                if isinstance(unsealed, TPM2B_DATA):
                    return bytes(unsealed.buffer)
                return bytes(unsealed)
        except Exception:
            pass

        # Secondary path: if tpm2-pytss is unavailable, use configured command hook.
        return self.command_fallback._read_command_key()

    def generate_key(self, key_id: str) -> None:
        raise NotImplementedError("TPM provider manages keys externally.")

    def get_key(self, key_id: str) -> bytes:
        return normalize_key_material(self._read_tpm_key_material())

    def list_keys(self) -> list[KeyRecord]:
        return [KeyRecord(key_id="external", created_at="external")]

    def get_active_key_id(self) -> str:
        return "external"

    def set_active_key(self, key_id: str) -> None:
        if key_id != "external":
            raise ValueError("Only 'external' is supported for TPM provider.")


class YubiKeyProvider(KeyProvider):
    def __init__(self) -> None:
        self.command_fallback = CommandKeyProvider("SECURECFG_YUBIKEY_COMMAND")

    def _read_yubikey_material(self) -> bytes:
        # Preferred direct integration via yubikey-manager if installed.
        try:
            from ykman.device import scan_devices  # type: ignore
            from yubikit.core.smartcard import SmartCardConnection  # type: ignore
            from yubikit.yubiotp import SLOT, YubiOtpSession  # type: ignore

            challenge = os.environ.get("SECURECFG_YUBIKEY_CHALLENGE", "securecfg-hmac").encode("utf-8")
            slot_env = os.environ.get("SECURECFG_YUBIKEY_SLOT", "2").strip()
            slot = SLOT.TWO if slot_env == "2" else SLOT.ONE

            devices = scan_devices()
            for dev, _info in devices.values():
                with dev.open_connection(SmartCardConnection) as conn:
                    session = YubiOtpSession(conn)
                    response = session.calculate_hmac_sha1(slot, challenge)
                    return bytes(response)
        except Exception:
            pass

        # Secondary path: if ykman/yubikit is unavailable, use configured command hook.
        return self.command_fallback._read_command_key()

    def generate_key(self, key_id: str) -> None:
        raise NotImplementedError("YubiKey provider manages keys externally.")

    def get_key(self, key_id: str) -> bytes:
        return normalize_key_material(self._read_yubikey_material())

    def list_keys(self) -> list[KeyRecord]:
        return [KeyRecord(key_id="external", created_at="external")]

    def get_active_key_id(self) -> str:
        return "external"

    def set_active_key(self, key_id: str) -> None:
        if key_id != "external":
            raise ValueError("Only 'external' is supported for YubiKey provider.")


def get_provider(name: str) -> KeyProvider:
    norm = name.lower().strip()
    if norm == "software":
        return SoftwareKeyProvider()
    if norm == "tpm":
        return TPMKeyProvider()
    if norm in {"yubikey", "yubi"}:
        return YubiKeyProvider()
    raise ValueError(f"Unsupported provider: {name}")

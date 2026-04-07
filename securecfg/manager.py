from __future__ import annotations

"""High-level operations for encrypted env handling and key lifecycle policy checks."""

import os
from datetime import datetime, timezone
from pathlib import Path

from .crypto import Envelope, decrypt_envelope, encrypt_bytes
from .key_providers import KeyProvider, SoftwareKeyProvider, get_provider


class SecureConfigManager:
    """Facade used by CLI and SDK consumers.

    The class intentionally keeps policy handling simple and environment-driven,
    so teams can opt in without introducing complex configuration files.
    """

    def __init__(self, provider_name: str = "software", provider: KeyProvider | None = None) -> None:
        self.provider = provider or get_provider(provider_name)

    def _env_bool(self, name: str, default: bool = False) -> bool:
        raw = os.environ.get(name)
        if raw is None:
            return default
        return raw.strip().lower() in {"1", "true", "yes", "on"}

    def _env_int(self, name: str) -> int | None:
        raw = os.environ.get(name)
        if not raw:
            return None
        return int(raw)

    def _key_age_days(self, key_id: str) -> float | None:
        """Return key age in days when provider metadata includes a timestamp."""
        try:
            for item in self.provider.list_keys():
                if item.key_id != key_id:
                    continue
                created = item.created_at.strip()
                if not created or created == "external":
                    return None
                dt = datetime.fromisoformat(created.replace("Z", "+00:00"))
                now = datetime.now(timezone.utc)
                return (now - dt).total_seconds() / 86400.0
        except Exception:
            return None
        return None

    def _enforce_encrypt_policy(self, key_id: str) -> None:
        max_age_days = self._env_int("SECURECFG_KEY_MAX_AGE_DAYS")
        if max_age_days is None:
            return
        age_days = self._key_age_days(key_id)
        if age_days is None:
            return
        if age_days > float(max_age_days):
            raise ValueError(
                f"Active key '{key_id}' is older than policy ({age_days:.1f}d > {max_age_days}d). Rotate key first."
            )

    def _enforce_decrypt_policy(self, envelope_key_id: str) -> None:
        deny_old = self._env_bool("SECURECFG_DENY_OLD_KEY_DECRYPT", default=False)
        if not deny_old:
            return
        active_key_id = self.provider.get_active_key_id()
        if envelope_key_id != active_key_id:
            raise ValueError(
                f"Decrypt denied by policy: envelope key '{envelope_key_id}' is not active key '{active_key_id}'."
            )

    def _enforce_rotation_policy(self, active_key_id: str) -> None:
        rotate_after_days = self._env_int("SECURECFG_ROTATE_AFTER_DAYS")
        if rotate_after_days is None:
            return
        age_days = self._key_age_days(active_key_id)
        if age_days is None:
            return
        if age_days > float(rotate_after_days):
            raise ValueError(
                f"Rotation required by policy: active key '{active_key_id}' is {age_days:.1f}d old (limit {rotate_after_days}d)."
            )

    def get_policy_status(self) -> dict[str, str]:
        """Build a short, human-readable policy summary for the active key."""
        active_key_id = self.provider.get_active_key_id()
        age_days = self._key_age_days(active_key_id)

        rotate_after_days = self._env_int("SECURECFG_ROTATE_AFTER_DAYS")
        max_age_days = self._env_int("SECURECFG_KEY_MAX_AGE_DAYS")
        deny_old = self._env_bool("SECURECFG_DENY_OLD_KEY_DECRYPT", default=False)

        status = "ok"
        details: list[str] = []

        if age_days is None:
            details.append("key age: unknown")
        else:
            details.append(f"key age: {age_days:.1f}d")

        if rotate_after_days is not None and age_days is not None and age_days > float(rotate_after_days):
            status = "fail"
            details.append(f"rotation required: age>{rotate_after_days}d")
        elif rotate_after_days is not None:
            details.append(f"rotation window: {rotate_after_days}d")

        if max_age_days is not None and age_days is not None and age_days > float(max_age_days):
            status = "fail"
            details.append(f"max age exceeded: age>{max_age_days}d")
        elif max_age_days is not None:
            details.append(f"max age: {max_age_days}d")

        details.append(f"deny old key decrypt: {'on' if deny_old else 'off'}")

        return {
            "status": status,
            "active_key_id": active_key_id,
            "details": "; ".join(details),
        }

    def ensure_initialized(self, key_id: str = "k-default") -> str:
        try:
            return self.provider.get_active_key_id()
        except Exception:
            if isinstance(self.provider, SoftwareKeyProvider):
                self.provider.generate_key(key_id)
                self.provider.set_active_key(key_id)
                return key_id
            raise

    def init_key(self, key_id: str) -> str:
        self.provider.generate_key(key_id)
        self.provider.set_active_key(key_id)
        return key_id

    def list_keys(self) -> list[str]:
        active = None
        try:
            active = self.provider.get_active_key_id()
        except Exception:
            active = None

        result: list[str] = []
        for item in self.provider.list_keys():
            prefix = "*" if item.key_id == active else " "
            result.append(f"{prefix} {item.key_id} ({item.created_at})")
        return result

    def encrypt_env_file(self, input_path: str, output_path: str) -> None:
        input_file = Path(input_path)
        output_file = Path(output_path)

        plaintext = input_file.read_bytes()
        key_id = self.provider.get_active_key_id()
        self._enforce_rotation_policy(key_id)
        self._enforce_encrypt_policy(key_id)
        key = self.provider.get_key(key_id)

        envelope = encrypt_bytes(plaintext, key_id=key_id, key=key, metadata={"source": str(input_file.name)})
        output_file.write_text(envelope.to_json(), encoding="utf-8")

    def decrypt_env_file(self, input_path: str, output_path: str) -> None:
        input_file = Path(input_path)
        output_file = Path(output_path)

        envelope = Envelope.from_json(input_file.read_text(encoding="utf-8"))
        self._enforce_decrypt_policy(envelope.key_id)
        key = self.provider.get_key(envelope.key_id)
        plaintext = decrypt_envelope(envelope, key)

        output_file.write_bytes(plaintext)

    def rotate_key(self, input_path: str, output_path: str, new_key_id: str | None = None) -> str:
        input_file = Path(input_path)
        output_file = Path(output_path)

        envelope = Envelope.from_json(input_file.read_text(encoding="utf-8"))
        old_key = self.provider.get_key(envelope.key_id)
        plaintext = decrypt_envelope(envelope, old_key)

        if new_key_id is None:
            new_key_id = "k-rotated"
        if isinstance(self.provider, SoftwareKeyProvider):
            try:
                self.provider.generate_key(new_key_id)
            except ValueError:
                pass
            self.provider.set_active_key(new_key_id)
        else:
            new_key_id = self.provider.get_active_key_id()

        new_key = self.provider.get_key(new_key_id)
        rotated = encrypt_bytes(plaintext, key_id=new_key_id, key=new_key, metadata={"rotated_from": envelope.key_id})
        output_file.write_text(rotated.to_json(), encoding="utf-8")
        return new_key_id

from __future__ import annotations

"""Command-line entrypoint for Secure Config."""

import argparse
import sys
from datetime import datetime, timezone

from .manager import SecureConfigManager


def _default_key_id() -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    return f"k-{stamp}"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="securecfg", description="Secure Config / Secrets Manager")
    sub = parser.add_subparsers(dest="command", required=True)

    init_p = sub.add_parser("init-key", help="Create and set an active key")
    init_p.add_argument("--key-id", default=_default_key_id())
    init_p.add_argument("--provider", default="software")

    list_p = sub.add_parser("list-keys", help="List known keys")
    list_p.add_argument("--provider", default="software")

    enc_p = sub.add_parser("encrypt", help="Encrypt a plaintext .env file")
    enc_p.add_argument("--input", required=True)
    enc_p.add_argument("--output", required=True)
    enc_p.add_argument("--provider", default="software")

    dec_p = sub.add_parser("decrypt", help="Decrypt an encrypted envelope")
    dec_p.add_argument("--input", required=True)
    dec_p.add_argument("--output", required=True)
    dec_p.add_argument("--provider", default="software")

    rot_p = sub.add_parser("rotate", help="Rotate key and re-encrypt")
    rot_p.add_argument("--input", required=True)
    rot_p.add_argument("--output", required=True)
    rot_p.add_argument("--new-key-id", default=None)
    rot_p.add_argument("--provider", default="software")

    pol_p = sub.add_parser("policy-check", help="Check active key against configured lifecycle policy")
    pol_p.add_argument("--provider", default="software")

    return parser


def _print_policy(policy: dict[str, str]) -> None:
    print(f"Policy status: {policy['status']}")
    print(f"Active key: {policy['active_key_id']}")
    print(policy["details"])


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        mgr = SecureConfigManager(provider_name=args.provider)

        if args.command == "init-key":
            key_id = mgr.init_key(args.key_id)
            print(f"Initialized key: {key_id}")
            return 0

        if args.command == "list-keys":
            lines = mgr.list_keys()
            if not lines:
                print("No keys found.")
                return 0
            for line in lines:
                print(line)
            return 0

        if args.command == "encrypt":
            mgr.ensure_initialized()
            mgr.encrypt_env_file(args.input, args.output)
            print(f"Encrypted {args.input} -> {args.output}")
            return 0

        if args.command == "decrypt":
            mgr.decrypt_env_file(args.input, args.output)
            print(f"Decrypted {args.input} -> {args.output}")
            return 0

        if args.command == "rotate":
            new_key = mgr.rotate_key(args.input, args.output, args.new_key_id)
            print(f"Rotated key. Active key: {new_key}")
            return 0

        if args.command == "policy-check":
            policy = mgr.get_policy_status()
            _print_policy(policy)
            return 0 if policy["status"] == "ok" else 3

        parser.print_help()
        return 1
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

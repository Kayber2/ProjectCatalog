#!/usr/bin/env python3
"""Validate, sign, or verify the RunnerAuto remote ports catalog."""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

PUBLIC_KEY = bytes([
    83, 90, 131, 39, 89, 110, 195, 88, 75, 250, 162, 39, 141, 36, 59, 252,
    0, 253, 182, 186, 111, 174, 126, 173, 171, 239, 99, 162, 97, 120, 100, 226,
])
DEFAULT_CATALOG = Path(__file__).resolve().parents[1] / "catalog" / "ports-catalog.json"
DEFAULT_SIGNATURE = DEFAULT_CATALOG.with_suffix(DEFAULT_CATALOG.suffix + ".sig")


def validate(payload: bytes) -> dict:
    if len(payload) > 2 * 1024 * 1024:
        raise ValueError("catalog exceeds 2 MiB")
    document = json.loads(payload.decode("utf-8"))
    if not isinstance(document, dict):
        raise ValueError("root must be an object")
    for key in ("schema_version", "catalog_version", "generated_at", "min_runnerauto_version", "projects"):
        if key not in document:
            raise ValueError(f"missing field: {key}")
    if document["schema_version"] not in (1, 2):
        raise ValueError("unsupported schema_version")
    if not isinstance(document["catalog_version"], int) or document["catalog_version"] < 1:
        raise ValueError("catalog_version must be a positive integer")
    if not isinstance(document["projects"], list) or not 1 <= len(document["projects"]) <= 64:
        raise ValueError("projects must contain 1..64 entries")
    ids: set[str] = set()
    for project in document["projects"]:
        if not isinstance(project, dict):
            raise ValueError("each project must be an object")
        for key in ("id", "repository", "repository_url", "releases_url", "release_sources", "mirror_first", "mirror_only", "asset_names"):
            if key not in project:
                raise ValueError(f"project missing field: {key}")
        pid = project["id"]
        if not isinstance(pid, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", pid):
            raise ValueError(f"invalid project id: {pid!r}")
        if pid in ids:
            raise ValueError(f"duplicate project id: {pid}")
        ids.add(pid)
        if not isinstance(project["repository"], str) or not re.fullmatch(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+", project["repository"]):
            raise ValueError(f"invalid repository for {pid}")
        for key in ("repository_url", "releases_url"):
            check_https(project[key], f"{pid}.{key}")
        if project.get("alternative_releases_url") is not None:
            check_https(project["alternative_releases_url"], f"{pid}.alternative_releases_url")
        if not isinstance(project["release_sources"], list) or len(project["release_sources"]) > 10:
            raise ValueError(f"invalid release_sources for {pid}")
        for source in project["release_sources"]:
            if source.get("kind") not in ("forgejo_api", "github_api"):
                raise ValueError(f"unsupported source kind for {pid}")
            check_https(source.get("url", ""), f"{pid}.release_sources.url")
            if not isinstance(source.get("priority"), int) or source["priority"] < 0:
                raise ValueError(f"invalid source priority for {pid}")
        if not isinstance(project["mirror_first"], bool) or not isinstance(project["mirror_only"], bool):
            raise ValueError(f"mirror flags must be booleans for {pid}")
        if not isinstance(project["asset_names"], list) or len(project["asset_names"]) > 32:
            raise ValueError(f"invalid asset_names for {pid}")
        for asset in project["asset_names"]:
            if not isinstance(asset, str) or not asset or len(asset) > 180 or "/" in asset or "\\" in asset or asset in (".", ".."):
                raise ValueError(f"unsafe asset name for {pid}")
        support_assets = project.get("support_assets", [])
        if not isinstance(support_assets, list) or len(support_assets) > 16:
            raise ValueError(f"invalid support_assets for {pid}")
        support_ids: set[str] = set()
        for asset in support_assets:
            if not isinstance(asset, dict):
                raise ValueError(f"invalid support asset for {pid}")
            aid = asset.get("id")
            if not isinstance(aid, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", aid) or aid in support_ids:
                raise ValueError(f"invalid/duplicate support asset id for {pid}")
            support_ids.add(aid)
            name = asset.get("name")
            if not isinstance(name, str) or not name or len(name) > 180 or "/" in name or "\\" in name or name in (".", ".."):
                raise ValueError(f"unsafe support asset name for {pid}")
            check_https(asset.get("url", ""), f"{pid}.support_assets.url")
            digest = asset.get("sha256")
            if not isinstance(digest, str) or not re.fullmatch(r"[A-Fa-f0-9]{64}", digest):
                raise ValueError(f"invalid SHA-256 for {pid}.{aid}")
            size = asset.get("max_bytes")
            if not isinstance(size, int) or not 1 <= size <= 512 * 1024 * 1024:
                raise ValueError(f"invalid max_bytes for {pid}.{aid}")
        if pid == "vodka-rdna":
            if not project["mirror_only"]:
                raise ValueError("vodka-rdna must be mirror_only")
            if "vodka-rdna-win64.zip" not in [x.lower() for x in project["asset_names"]]:
                raise ValueError("vodka-rdna must list vodka-rdna-win64.zip")
            if not project["release_sources"]:
                raise ValueError("vodka-rdna requires a mirror release source")
            for source in project["release_sources"]:
                parsed = urlsplit(source["url"])
                if source["kind"] != "forgejo_api" or parsed.hostname == "github.com" or "vodka-rdna" not in parsed.path:
                    raise ValueError("vodka-rdna release sources must target its Forgejo mirror")
            shader_pack = next((asset for asset in support_assets if asset.get("id") == "base-shader-pack"), None)
            if not shader_pack or shader_pack.get("name", "").lower() != "vodka-win64.zip":
                raise ValueError("vodka-rdna requires base-shader-pack named vodka-win64.zip")
            if urlsplit(shader_pack["url"]).hostname == "github.com":
                raise ValueError("vodka-rdna shader support asset must not use direct GitHub")
    return document


def check_https(value: str, field: str) -> None:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a URL")
    parsed = urlsplit(value)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError(f"{field} must be HTTPS without credentials")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--sign", action="store_true", help="validate and sign the catalog")
    mode.add_argument("--verify", action="store_true", help="validate the catalog and verify its signature")
    parser.add_argument("--catalog", type=Path, default=DEFAULT_CATALOG)
    parser.add_argument("--signature", type=Path, default=DEFAULT_SIGNATURE)
    parser.add_argument("--key", type=Path, help="Ed25519 PKCS#8 PEM private key; may also use RUNNERAUTO_CATALOG_SIGNING_KEY")
    args = parser.parse_args()

    payload = args.catalog.read_bytes()
    document = validate(payload)
    if args.sign:
        key_path = args.key or (Path(os.environ["RUNNERAUTO_CATALOG_SIGNING_KEY"]) if os.environ.get("RUNNERAUTO_CATALOG_SIGNING_KEY") else None)
        if key_path is None:
            parser.error("--sign requires --key or RUNNERAUTO_CATALOG_SIGNING_KEY")
        try:
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        except ImportError as exc:
            raise SystemExit("Install the signing dependency first: python -m pip install cryptography") from exc
        private_key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        if not isinstance(private_key, Ed25519PrivateKey):
            raise ValueError("the private key must be Ed25519")
        public = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        if public != PUBLIC_KEY:
            raise ValueError("private key does not match the public key embedded in RunnerAuto")
        signature = private_key.sign(payload)
        args.signature.write_text(signature.hex() + "\n", encoding="ascii")
        print(f"Signed catalog v{document['catalog_version']} -> {args.signature}")
        return 0

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    signature = bytes.fromhex(args.signature.read_text(encoding="ascii").strip())
    if len(signature) != 64:
        raise ValueError("signature must be 64 bytes")
    Ed25519PublicKey.from_public_bytes(PUBLIC_KEY).verify(signature, payload)
    print(f"Valid catalog signature: v{document['catalog_version']} ({len(document['projects'])} projects)")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:  # keep CI and manual signing errors actionable
        print(f"catalog error: {error}", file=sys.stderr)
        raise SystemExit(1)

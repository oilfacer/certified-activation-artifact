#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Resolve DBMS Docker tags to immutable @sha256:... RepoDigests from docker_pins.json.

Every live and smoke script in ``artifact/scripts/`` and ``reproduce_tables.sh``
routes image references through :func:`resolve_image` so executions never rely
on floating ``:tag`` refs that may drift on Docker Hub.

Zero LLM calls and zero forbidden network imports.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

ARTIFACT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PINS_PATH = ARTIFACT_ROOT / "docker_pins.json"

_PINS_CACHE: dict[Path, dict[str, dict[str, Any]]] = {}
_LOCAL_IMAGE_ID_CACHE: dict[str, str | None] = {}


def load_pins(pins_path: Path | None = None) -> dict[str, dict[str, Any]]:
    """Load tag -> entry mapping from ``docker_pins.json``."""
    path = (pins_path or DEFAULT_PINS_PATH).resolve()
    if path in _PINS_CACHE:
        return _PINS_CACHE[path]
    raw = json.loads(path.read_text(encoding="utf-8"))
    mapping: dict[str, dict[str, Any]] = {}
    for group in (
        "core_study_images",
        "historical_regression_images",
        "reference_abstain_and_base_images",
    ):
        for entry in raw.get(group, []):
            tag = entry.get("tag")
            if tag:
                mapping[tag] = entry
    _PINS_CACHE[path] = mapping
    return mapping


def pinned_entry_for(image_ref: str, pins_path: Path | None = None) -> dict[str, Any] | None:
    """Return the full ``docker_pins.json`` entry for ``image_ref``, or ``None``."""
    return load_pins(pins_path).get(image_ref)


def pinned_digest_for(image_ref: str, pins_path: Path | None = None) -> str | None:
    """Return the immutable ``repo@sha256:...`` digest for ``image_ref`` offline."""
    if "@sha256:" in image_ref:
        return image_ref
    entry = pinned_entry_for(image_ref, pins_path=pins_path)
    if entry is None:
        return None
    return entry.get("repo_digest")


def _local_image_id(ref: str) -> str | None:
    """Inspect a local Docker image reference and return its Image ID, or None."""
    if ref in _LOCAL_IMAGE_ID_CACHE:
        return _LOCAL_IMAGE_ID_CACHE[ref]
    try:
        res = subprocess.run(
            ["docker", "image", "inspect", "--format", "{{.Id}}", ref],
            capture_output=True,
            text=True,
            timeout=15,
        )
        img_id = res.stdout.strip() if res.returncode == 0 and res.stdout.strip() else None
    except Exception:
        img_id = None
    _LOCAL_IMAGE_ID_CACHE[ref] = img_id
    return img_id


def resolve_image(
    image_ref: str,
    *,
    require_local_digest: bool = False,
    pins_path: Path | None = None,
) -> str:
    """Resolve a floating tag (e.g. ``mysql:9.7.4``) to its pinned ``@sha256:...`` digest.

    Resolution policy:
    1. Already digest-pinned refs (``*@sha256:*``) are returned verbatim.
    2. Custom/local images absent from ``docker_pins.json`` (e.g. ``mysql94-gcov:latest``)
       or images with ``repo_digest: null`` are returned verbatim.
    3. If ``PAPER_A_ALLOW_FLOATING_TAGS=1`` is explicitly set, emit a stderr warning
       and return the floating tag.
    4. If the pinned ``repo_digest`` is cached locally, return ``repo_digest``.
    5. If ``repo_digest`` is not cached locally:
       - When ``require_local_digest`` or ``PAPER_A_REQUIRE_PINNED_DIGEST=1`` is set,
         raise ``RuntimeError`` with exact ``docker pull`` instructions.
       - If the local tag exists and its Image ID matches the pinned ``image_id``
         (e.g. imported via ``docker load``), warn once and return ``image_ref``.
       - Otherwise return ``repo_digest`` so Docker pulls the exact pinned digest
         rather than a drifted floating tag.
    """
    if "@sha256:" in image_ref:
        return image_ref

    entry = pinned_entry_for(image_ref, pins_path=pins_path)
    if entry is None:
        return image_ref

    digest = entry.get("repo_digest")
    if not digest:
        return image_ref

    if os.environ.get("PAPER_A_ALLOW_FLOATING_TAGS") == "1":
        print(
            f"[docker_pins] WARNING: PAPER_A_ALLOW_FLOATING_TAGS=1; using floating tag "
            f"{image_ref} instead of pinned {digest}",
            file=sys.stderr,
        )
        return image_ref

    if _local_image_id(digest) is not None:
        return digest

    strict = require_local_digest or os.environ.get("PAPER_A_REQUIRE_PINNED_DIGEST") == "1"
    if strict:
        raise RuntimeError(
            f"Pinned image digest for {image_ref} is not present locally: {digest}. "
            f"Pull it explicitly with: docker pull {digest}"
        )

    expected_id = entry.get("image_id")
    local_tag_id = _local_image_id(image_ref)
    if local_tag_id and expected_id and local_tag_id == expected_id:
        print(
            f"[docker_pins] NOTE: {image_ref} matches pinned image_id {expected_id[:19]} "
            f"without RepoDigests metadata; using local tag.",
            file=sys.stderr,
        )
        return image_ref

    if local_tag_id and expected_id and local_tag_id != expected_id:
        print(
            f"[docker_pins] WARNING: local floating tag {image_ref} has image_id "
            f"{local_tag_id[:19]} != pinned {expected_id[:19]}; enforcing pinned digest {digest}.",
            file=sys.stderr,
        )
    return digest


def verify_local_images(pins_path: Path | None = None) -> dict[str, Any]:
    """Check local Docker cache against all entries in ``docker_pins.json``."""
    pins = load_pins(pins_path)
    rows: list[dict[str, Any]] = []
    present_digest = 0
    missing_digest = 0
    no_digest_entries = 0
    for tag, entry in pins.items():
        digest = entry.get("repo_digest")
        if not digest:
            no_digest_entries += 1
            rows.append({
                "tag": tag,
                "repo_digest": None,
                "digest_cached": False,
                "tag_cached": _local_image_id(tag) is not None,
            })
            continue
        cached = _local_image_id(digest) is not None
        if cached:
            present_digest += 1
        else:
            missing_digest += 1
        rows.append({
            "tag": tag,
            "repo_digest": digest,
            "digest_cached": cached,
            "tag_cached": _local_image_id(tag) is not None,
        })
    return {
        "total_entries": len(pins),
        "present_by_digest": present_digest,
        "missing_by_digest": missing_digest,
        "no_repo_digest": no_digest_entries,
        "images": rows,
    }


def run_selftest() -> int:
    pins = load_pins()
    assert len(pins) >= 28, f"Expected >=28 pinned images, got {len(pins)}"

    raw = json.loads(DEFAULT_PINS_PATH.read_text(encoding="utf-8"))
    for entry in raw["core_study_images"]:
        tag = entry["tag"]
        rd = entry["repo_digest"]
        assert rd and "@sha256:" in rd, f"Core study image missing digest: {tag}"
        assert pinned_digest_for(tag) == rd

    assert pinned_digest_for("mysql:9.7.4") == (
        "mysql@sha256:86b390ef642f89a0157d6215dee33ddc928b8b0ecab173117f56f6c40cb24eab"
    )
    assert pinned_digest_for("mariadb:12.3.3") == (
        "mariadb@sha256:d46e102fa8b9b72bfcdeb56f9dd538742092119dc8b11f31fe662605cd234cd9"
    )
    assert pinned_digest_for("mysql:9.7.1") == (
        "mysql@sha256:cbade841779f1661300e705721f9d2ff159865cc7a8a291affbff43ac6ec7f1d"
    )
    assert pinned_digest_for("mysql:9.4.0") == (
        "mysql@sha256:135bc87cce147c3d28cecb9ad270b814cb52805af7ddeea83bfcaf157d05a6b2"
    )
    # Already digest-pinned or custom local images pass through unchanged.
    already = "mysql@sha256:86b390ef642f89a0157d6215dee33ddc928b8b0ecab173117f56f6c40cb24eab"
    assert resolve_image(already) == already
    assert resolve_image("mysql94-gcov:latest") == "mysql94-gcov:latest"

    print(
        f"docker_pins.py --selftest: PASS "
        f"(pins={len(pins)}, core_digests={len(raw['core_study_images'])})"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--resolve", metavar="TAG", help="Resolve a Docker tag to its pinned @sha256: digest")
    ap.add_argument("--require-local", action="store_true", help="Fail if pinned digest is not cached locally")
    ap.add_argument("--verify-local", action="store_true", help="Report local cache status for all pinned images")
    ap.add_argument("--json", action="store_true", help="Emit JSON for --verify-local")
    ap.add_argument("--selftest", action="store_true", help="Run offline unit tests")
    args = ap.parse_args(argv)

    if args.selftest:
        return run_selftest()
    if args.resolve:
        print(resolve_image(args.resolve, require_local_digest=args.require_local))
        return 0
    if args.verify_local:
        rep = verify_local_images()
        if args.json:
            print(json.dumps(rep, indent=2, sort_keys=True))
        else:
            print(
                f"Docker pins local check: {rep['present_by_digest']}/"
                f"{rep['total_entries'] - rep['no_repo_digest']} digest-pinned images cached locally "
                f"(no_repo_digest={rep['no_repo_digest']})"
            )
            for r in rep["images"]:
                if r["repo_digest"] and not r["digest_cached"]:
                    print(f"  MISSING: {r['tag']} -> {r['repo_digest']}")
        return 0 if rep["missing_by_digest"] == 0 else 1

    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

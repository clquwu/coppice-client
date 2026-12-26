#!/usr/bin/env python3
"""Check that the pinned engine differs only in the documented integration patch."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_CHANGES = {
    "build.rs", "src/archive.rs", "src/archive/objects_sqlite.rs", "src/client.rs", "src/client/pages.rs", "src/driver.rs", "src/lib.rs",
    "src/storage.rs", "src/storage/keys.rs", "src/storage/keys/apple.rs",
    "src/storage/sqlite.rs", "src/storage/sqlite/sections.rs", "tests/sqlite.rs",
    "src/history.rs", "src/ratchet.rs", "native/keychain.m",
    "src/network.rs", "src/concealed/proxy.rs", "tests/network.rs",
    "src/transport.rs", "src/replication.rs", "tests/driver.rs", "tests/flows.rs", "tests/bootstrap.rs",
    "src/authority/approvals.rs", "docs/lifecycle.md", "docs/deployment.md",
    "src/replication/sqlite.rs",
    "src/crypto.rs", "src/crypto/oqs.rs", "src/directory.rs", "native/bridge.c",
    "src/governance.rs", "src/shared.rs", "src/authority.rs", "src/inventory.rs", "src/inventory/durable.rs", "src/client/tests.rs", "src/bootstrap.rs",
}
EXPECTED_ADDITIONS = {"src/client/send_operations.rs", "tests/send_recovery.rs", "native/seeded_falcon.c", "src/client/enrollment_receipts.rs", "src/client/inventory_operations.rs", "src/introduction.rs", "src/governance/host.rs", "src/governance/child.rs", "src/governance/document.rs"}
original = json.loads((ROOT / "engine-origin.json").read_text())["files"]
missing = [name for name in original if not (ROOT / "engine" / name).is_file()]
changed = {name for name, digest in original.items() if (ROOT / "engine" / name).is_file()
           and hashlib.sha256((ROOT / "engine" / name).read_bytes()).hexdigest() != digest}
additions = {str(path.relative_to(ROOT / "engine")) for base in ["src", "tests", "native", "vendor"]
             for path in (ROOT / "engine" / base).rglob("*") if path.is_file()} - original.keys()
if missing or changed != EXPECTED_CHANGES or additions != EXPECTED_ADDITIONS:
    raise SystemExit(f"Unexpected pinned engine changes: missing={missing}, changed={sorted(changed)}, added={sorted(additions)}")
print(f"Pinned engine: {len(original)} original files; {len(changed)} documented edits, {len(additions)} additions; vendored algorithm sources unchanged")

"""Rebuild the Stage 3 PSB reference registry from the genuine APK corpus.

Run from anywhere:

    .venv\\Scripts\\python.exe apks\\sync_registry.py

For every *base* APK in ``apks/genuine`` (split APKs are skipped) this records
the values that can actually be measured from the file:

* package name / version
* signing-certificate SHA-256 fingerprint and issuer
* whole-file SHA-256
* requested permissions
* compiled-code payload digest (``classes*.dex`` identity, so a rebranded
  rebuild of the same code is still recognised)

``apk_path`` is stored relative to the repository root so the twin engine can
decompile the same reference at analysis time regardless of the working
directory. Fields that require a measured reference (resource hashes,
endpoint corpus, class inventory) are left empty and the comparators report
NO_REFERENCE rather than inventing evidence.

Existing curated entries are updated in place; entries with no matching APK are
left untouched. Package aliases are recorded so older reports/URLs that used a
former package name still resolve to the same reference app.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import sys
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pipeline.stage2_static.cert_analyzer import CertificateAnalyzer
from pipeline.stage2_static.manifest_parser import ManifestParser
from pipeline.stage3_twin.code_diff import code_payload_digest

GENUINE_DIR = REPO_ROOT / "apks" / "genuine"
REGISTRY_PATH = REPO_ROOT / "pipeline" / "stage3_twin" / "psb_registry.json"

# Canonical measured identity for each corpus file. ``aliases`` are package
# names that older versions of the registry (and previously stored reports)
# used for the same app.
APP_METADATA = {
    "sbi": {
        "bank": "State Bank of India",
        "app_name": "YONO SBI",
        "aliases": ["com.sbi.lotus"],
    },
    "hdfc": {
        "bank": "HDFC Bank",
        "app_name": "HDFC Bank MobileBanking",
        "aliases": ["com.snapwork.hdfc"],
    },
    "idbi": {
        "bank": "IDBI Bank",
        "app_name": "IDBI Bank Mobile Banking",
        "aliases": [],
    },
    "imobile": {
        "bank": "ICICI Bank",
        "app_name": "iMobile Pay",
        "aliases": ["com.icici.mobile"],
    },
    "kotak": {
        "bank": "Kotak Mahindra Bank",
        "app_name": "Kotak Mobile Banking",
        "aliases": ["com.msf.kbank.mobile"],
    },
    "zen_lyfe": {
        "bank": "Bank of Maharashtra",
        "app_name": "ZEN LYFE",
        "aliases": [],
    },
}


def _androguard_apk(apk_path: Path):
    try:
        from androguard.core.apk import APK  # androguard >= 4.x
    except ImportError:
        from androguard.core.bytecodes.apk import APK  # androguard 3.x
    return APK(str(apk_path))


def _measure(apk_path: Path) -> dict:
    """Measure identity fields from one genuine base APK."""
    manifest = ManifestParser().parse(str(apk_path))
    cert = CertificateAnalyzer().analyze(str(apk_path))

    package_name = manifest.get("package_name")
    version_name = manifest.get("version_name")
    version_code = manifest.get("version_code")
    permissions = [
        p.strip() for p in (manifest.get("permissions") or []) if p and p.strip()
    ]

    # Some publishers (notably SBI) wrap their binary manifest in a way that
    # makes AXMLPrinter drop attribute namespaces. androguard's APK wrapper
    # still recovers the real package/version/permission list, so use it as a
    # fallback rather than recording an empty or wrong reference.
    if not package_name or not permissions or not version_name:
        try:
            apk = _androguard_apk(apk_path)
            package_name = package_name or apk.get_package()
            version_name = version_name or apk.get_androidversion_name()
            version_code = version_code or apk.get_androidversion_code()
            if not permissions:
                permissions = sorted(
                    {p.strip() for p in apk.get_permissions() if p and p.strip()}
                )
        except Exception as exc:  # noqa: BLE001 - fallback is best-effort
            print(f"  warning: androguard fallback failed for {apk_path.name}: {exc}")

    with zipfile.ZipFile(apk_path) as zf:
        dex_count = sum(
            1 for n in zf.namelist() if n.startswith("classes") and n.endswith(".dex")
        )
    if not dex_count:
        raise ValueError("split/config APK has no classes*.dex")

    return {
        "package_name": package_name,
        "version_name": version_name or "",
        "version_code": str(version_code or ""),
        "sha256": hashlib.sha256(apk_path.read_bytes()).hexdigest(),
        "apk_path": apk_path.relative_to(REPO_ROOT).as_posix(),
        "cert_sha256_fingerprint": cert.get("sha256_fingerprint") or "",
        "cert_issuer": cert.get("issuer") or "",
        "cert_self_signed": bool(cert.get("is_self_signed")),
        "permissions": sorted(set(permissions)),
        "dex_count": dex_count,
        # Exact identity of the compiled code payload (classes*.dex). Twins are
        # byte-identical builds apart from the signature, so this lets Stage 3
        # recognise a rebranded clone whose package name no longer matches.
        "code_digest": code_payload_digest(apk_path),
    }


def _same_app(entry: dict, measured: dict, metadata: dict) -> bool:
    names = {entry.get("package_name"), *(entry.get("package_aliases") or [])}
    return bool(names & {measured["package_name"], *metadata.get("aliases", [])})


def main() -> int:
    registry = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
    apps = registry.setdefault("apps", [])
    updated = 0
    added = 0
    skipped = []

    for stem, metadata in APP_METADATA.items():
        apk_path = GENUINE_DIR / f"{stem}.apk"
        if not apk_path.exists():
            skipped.append(f"{stem}: file missing")
            continue
        try:
            measured = _measure(apk_path)
        except Exception as exc:  # noqa: BLE001 - report and keep the old entry
            skipped.append(f"{stem}: {type(exc).__name__}: {exc}")
            continue

        entry = next((e for e in apps if _same_app(e, measured, metadata)), None)
        if entry is None:
            entry = {
                "bank": metadata["bank"],
                "app_name": metadata["app_name"],
                "hardcoded_endpoints": [],
                "resource_phash_corpus": {},
                "class_inventory": {},
            }
            apps.append(entry)
            added += 1
        else:
            updated += 1

        # Aliases include the old registry name plus any explicitly listed
        # former names. The measured name is never duplicated into the list.
        old_names = {
            e.get("package_name") for e in apps
            if e is not entry and e.get("package_name") != measured["package_name"]
        }
        aliases = {
            *(metadata.get("aliases") or []),
            *((entry.get("package_aliases") or [])),
        }
        if entry.get("package_name") and entry["package_name"] != measured["package_name"]:
            aliases.add(entry["package_name"])
        aliases -= {measured["package_name"]}
        # Do not keep aliases that belong to a different app's canonical name.
        aliases -= old_names

        entry.update(
            {
                "bank": metadata["bank"],
                "app_name": metadata["app_name"],
                "package_name": measured["package_name"],
                "package_aliases": sorted(aliases),
                "version_name": measured["version_name"],
                "version_code": measured["version_code"],
                "sha256": measured["sha256"],
                "apk_path": measured["apk_path"],
                "cert_sha256_fingerprint": measured["cert_sha256_fingerprint"],
                "cert_issuer": measured["cert_issuer"],
                "cert_self_signed": measured["cert_self_signed"],
                "permissions": measured["permissions"],
                "code_digest": measured["code_digest"],
                "hardcoded_endpoints": [],
                "resource_phash_corpus": {},
                "class_inventory": {},
            }
        )
        print(
            f"  {stem}.apk -> {measured['package_name']} "
            f"({measured['dex_count']} dex, {len(measured['permissions'])} permissions, "
            f"cert {measured['cert_sha256_fingerprint'][:17]}...)"
        )

    registry["last_updated"] = datetime.datetime.now(
        datetime.timezone.utc
    ).isoformat()
    registry["note"] = (
        "Entries with a non-empty sha256/apk_path/cert_sha256_fingerprint were "
        "measured from apks/genuine by apks/sync_registry.py. Entries without "
        "them are name-only placeholders and intentionally produce NO_REFERENCE "
        "for L1/L3/L4 instead of fabricated evidence."
    )
    REGISTRY_PATH.write_text(
        json.dumps(registry, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    print(
        f"Registry written to {REGISTRY_PATH} "
        f"({updated} updated, {added} added, {len(apps)} total)"
    )
    for item in skipped:
        print(f"  skipped {item}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

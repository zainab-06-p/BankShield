import hashlib
import struct
import zipfile
from pathlib import Path

from loguru import logger

WEIGHT = 0.28


def code_payload_digest(apk_path: str | Path) -> str:
    """SHA-256 over an APK's compiled code payload (``classes*.dex``).

    The DEX bytes are what a repackager normally keeps untouched while
    changing the package name and re-signing. Hashing them (entry name +
    entry hash, order-independent) gives an exact, cheap identity check that
    still works when the package name no longer resembles the bank's.

    Returns an empty string when the APK has no readable DEX payload.
    """
    try:
        with zipfile.ZipFile(apk_path) as archive:
            dex_names = sorted(
                name for name in archive.namelist()
                if name.startswith("classes") and name.endswith(".dex")
            )
            digests = [
                f"{name}:{hashlib.sha256(archive.read(name)).hexdigest()}"
                for name in dex_names
            ]
    except Exception as exc:  # noqa: BLE001 - invalid APK, caller skips the check
        logger.debug(f"Code payload digest unavailable for {apk_path}: {exc}")
        return ""

    if not digests:
        return ""
    return hashlib.sha256("\n".join(digests).encode()).hexdigest()


def _uleb128(data: bytes, offset: int) -> tuple[int, int]:
    """Decode an unsigned LEB128 value; bounds-safe for malformed DEX files."""
    result = 0
    shift = 0
    while True:
        if offset >= len(data):
            raise ValueError("truncated uleb128")
        byte = data[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, offset
        shift += 7
        if shift > 35:
            raise ValueError("uleb128 too long")


def _class_inventory_from_dex(data: bytes) -> set[str]:
    """Fully-qualified class names from a single ``classes*.dex`` buffer.

    This is a deliberately small, dependency-free reader of the DEX header,
    string-id/type-id tables and class-def table. It avoids requiring apktool
    or androguard just to inventory classes, which matters on clean installs
    and for the (large, split-dex) Indian banking APKs in this corpus.
    """
    classes: set[str] = set()
    if len(data) < 0x70 or not data.startswith(b"dex\n"):
        return classes

    (string_ids_size,) = struct.unpack_from("<I", data, 0x38)
    (string_ids_off,) = struct.unpack_from("<I", data, 0x3C)
    (type_ids_size,) = struct.unpack_from("<I", data, 0x40)
    (type_ids_off,) = struct.unpack_from("<I", data, 0x44)
    (class_defs_size,) = struct.unpack_from("<I", data, 0x60)
    (class_defs_off,) = struct.unpack_from("<I", data, 0x64)

    if (
        string_ids_off + string_ids_size * 4 > len(data)
        or type_ids_off + type_ids_size * 4 > len(data)
        or class_defs_off + class_defs_size * 32 > len(data)
    ):
        raise ValueError("DEX table bounds exceed file size")

    string_offsets = struct.unpack_from(f"<{string_ids_size}I", data, string_ids_off)
    type_string_idx = struct.unpack_from(f"<{type_ids_size}I", data, type_ids_off)

    for i in range(class_defs_size):
        (class_idx,) = struct.unpack_from("<I", data, class_defs_off + 32 * i)
        if class_idx >= type_ids_size:
            continue
        string_idx = type_string_idx[class_idx]
        if string_idx >= string_ids_size:
            continue
        _, offset = _uleb128(data, string_offsets[string_idx])
        end = data.find(b"\x00", offset)
        if end < 0:
            continue
        descriptor = data[offset:end].decode("utf-8", "replace")
        if descriptor.startswith("L") and descriptor.endswith(";"):
            classes.add(descriptor[1:-1].replace("/", "."))
    return classes


def _class_inventory_from_apk(apk_path: str | Path) -> set[str]:
    """Inventory classes directly from every ``classes*.dex`` in an APK."""
    classes: set[str] = set()
    try:
        with zipfile.ZipFile(apk_path) as archive:
            dex_entries = sorted(
                n for n in archive.namelist()
                if n.startswith("classes") and n.endswith(".dex")
            )
            for entry in dex_entries:
                try:
                    classes.update(_class_inventory_from_dex(archive.read(entry)))
                except Exception as exc:  # noqa: BLE001 - one bad dex is not fatal
                    logger.warning(f"DEX class inventory failed for {entry} in {apk_path}: {exc}")
    except Exception as exc:  # noqa: BLE001 - invalid APK, caller degrades to NO_REFERENCE
        logger.warning(f"APK class inventory failed for {apk_path}: {exc}")
    return classes


def _class_inventory_from_smali(base_dir: Path) -> set[str]:
    """Fully-qualified class names derived from the smali file tree.

    Accepts either an apktool output dir (containing smali/, smali_classes2/,
    ...) or a dir that directly contains those smali trees.
    """
    classes = set()
    base_dir = Path(base_dir)
    if not base_dir.exists():
        return classes

    # Prefer the smali trees (apktool layout: smali/, smali_classes2/, ...).
    roots = [d for d in base_dir.iterdir()
             if d.is_dir() and d.name.startswith("smali")]
    # Fall back to a flat directory that itself holds .smali files.
    if not roots and list(base_dir.glob("*.smali")):
        roots = [base_dir]

    for root in roots:
        for smali_file in root.rglob("*.smali"):
            rel = smali_file.relative_to(root)
            classes.add(str(rel).replace("\\", "/")[:-len(".smali")].replace("/", "."))
    return classes


class CodeDiffer:
    """
    Level 3 — Code Structure Diff (class inventory).

    Phase A (class-level diff): injected classes present in the suspicious
    APK but absent from the reference are the strongest code-level signal.
    The reference inventory comes from the PSB registry metadata; when a real
    corpus APK is provided (candidate['apk_path']), it is decompiled on the
    fly so both sides are measured the same way.

    Phase B (AST-level method diff via javalang) is a documented extension
    for production; Phase C (smali string delta) is covered by L5 + Stage 2.
    """

    def diff(self, static_result: dict, candidate: dict, work_dir: str,
             suspicious_apk: str | None = None) -> dict:
        suspicious_classes = _class_inventory_from_smali(Path(work_dir) / "apktool_out")
        suspicious_source = "smali"
        if not suspicious_classes and suspicious_apk:
            suspicious_classes = _class_inventory_from_apk(suspicious_apk)
            suspicious_source = "dex"

        real_classes = set((candidate.get("class_inventory") or {}).get("class_names") or [])
        reference_source = "registry"
        if candidate.get("apk_path") and Path(candidate["apk_path"]).exists():
            real_classes = self._inventory_real_apk(candidate["apk_path"])
            reference_source = "apk"

        injected = sorted(suspicious_classes - real_classes)
        removed = sorted(real_classes - suspicious_classes)

        union = suspicious_classes | real_classes
        similarity = (
            round(len(suspicious_classes & real_classes) / len(union) * 100.0, 2)
            if union else 0.0
        )

        output = {
            "level": "L3_CODE",
            "total_classes_real": len(real_classes),
            "total_classes_suspicious": len(suspicious_classes),
            "injected_classes": injected[:50],
            "injected_classes_total": len(injected),
            "removed_classes": removed[:50],
            "removed_classes_total": len(removed),
            "class_similarity_score": similarity,
            "suspicious_source": suspicious_source,
            "reference_source": reference_source,
        }

        if not real_classes:
            output.update(injected_classes=[], injected_classes_total=0,
                          removed_classes=[], removed_classes_total=0,
                          class_similarity_score=0.0)
            output["status"] = "NO_REFERENCE"
            output["level_score"] = 0
            output["score_contribution"] = 0
            return output

        if not suspicious_classes:
            output.update(status="UNAVAILABLE", injected_classes=[], injected_classes_total=0,
                          removed_classes=[], removed_classes_total=0,
                          class_similarity_score=0.0,
                          level_score=0, score_contribution=0)
            return output

        output["status"] = "COMPLETED"
        level_score = self._score(output)
        output["level_score"] = level_score
        output["score_contribution"] = round(level_score * WEIGHT, 2)
        return output

    def _score(self, output: dict) -> float:
        injected_total = output["injected_classes_total"]
        removed_total = output["removed_classes_total"]
        total = output["total_classes_suspicious"] or 1

        score = 0.0
        if injected_total:
            score += 50.0
            score += min(30.0, (injected_total / total) * 100.0)
        if removed_total:
            score += min(20.0, removed_total * 2.0)
        return min(100.0, score)

    def _inventory_real_apk(self, apk_path: str) -> set[str]:
        """Inventory the real corpus APK's classes.

        Prefer a smali tree when apktool is installed (it gives the same
        representation as Phase A), otherwise read ``classes*.dex`` directly.
        """
        import shutil

        from pipeline.stage2_static.decompiler import Decompiler

        if shutil.which("apktool"):
            work = Path(apk_path).parent / "_real_corpus"
            try:
                out = Decompiler(str(work)).decompile_apktool(apk_path)
                classes = _class_inventory_from_smali(out)
                if classes:
                    return classes
            except Exception as e:
                logger.debug(f"Real corpus APK decompile unavailable ({apk_path}): {e}")

        classes = _class_inventory_from_apk(apk_path)
        if not classes:
            logger.warning(f"Real corpus APK class inventory empty ({apk_path})")
        return classes

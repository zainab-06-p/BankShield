from pathlib import Path

from loguru import logger

WEIGHT = 0.28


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

    def diff(self, static_result: dict, candidate: dict, work_dir: str) -> dict:
        suspicious_classes = _class_inventory_from_smali(Path(work_dir) / "apktool_out")

        real_classes = set((candidate.get("class_inventory") or {}).get("class_names") or [])
        if candidate.get("apk_path") and Path(candidate["apk_path"]).exists():
            real_classes = self._inventory_real_apk(candidate["apk_path"])

        injected = sorted(suspicious_classes - real_classes)
        removed = sorted(real_classes - suspicious_classes)

        output = {
            "level": "L3_CODE",
            "total_classes_real": len(real_classes),
            "total_classes_suspicious": len(suspicious_classes),
            "injected_classes": injected[:50],
            "injected_classes_total": len(injected),
            "removed_classes": removed[:50],
            "removed_classes_total": len(removed),
            "reference_source": "apk" if real_classes and not (candidate.get("class_inventory") or {}).get("class_names") else "registry",
        }

        if not real_classes:
            output.update(injected_classes=[], injected_classes_total=0,
                          removed_classes=[], removed_classes_total=0)
            output["status"] = "NO_REFERENCE"
            output["level_score"] = 0
            output["score_contribution"] = 0
            return output

        if not suspicious_classes:
            output.update(status="UNAVAILABLE", injected_classes=[], injected_classes_total=0,
                          removed_classes=[], removed_classes_total=0, level_score=0, score_contribution=0)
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
        """Decompile the real corpus APK and inventory its classes."""
        from pipeline.stage2_static.decompiler import Decompiler

        work = Path(apk_path).parent / "_real_corpus"
        try:
            out = Decompiler(str(work)).decompile_apktool(apk_path)
        except Exception as e:
            logger.warning(f"Real corpus APK decompile failed ({apk_path}): {e}")
            return set()
        return _class_inventory_from_smali(out)

from pathlib import Path

from loguru import logger

WEIGHT = 0.10
HAMMING_MATCH_THRESHOLD = 10

_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".gif"}


def _dhash_hex(image_path: Path) -> str | None:
    """64-bit difference hash (aHash variant) of an image, as hex."""
    try:
        from PIL import Image
    except ImportError as e:  # pragma: no cover
        logger.warning(f"Pillow not available, UI comparison skipped: {e}")
        return None

    try:
        with Image.open(image_path) as img:
            img = img.convert("L").resize((9, 8), Image.LANCZOS)
            pixels = list(img.getdata())
            bits = []
            for row in range(8):
                for col in range(8):
                    left = pixels[row * 9 + col]
                    right = pixels[row * 9 + col + 1]
                    bits.append("1" if left > right else "0")
            return hex(int("".join(bits), 2))[2:].zfill(16)
    except Exception as e:
        logger.debug(f"dHash failed for {image_path}: {e}")
        return None


def _hamming(a_hex: str, b_hex: str) -> int:
    a = int(a_hex, 16)
    b = int(b_hex, 16)
    return (a ^ b).bit_count()


def _image_corpus(res_dir: Path) -> dict[str, str]:
    """{relative resource path -> dhash hex} for every image in res/."""
    corpus = {}
    if not res_dir.exists():
        return corpus
    for image in res_dir.rglob("*"):
        if image.is_file() and image.suffix.lower() in _IMAGE_EXTS:
            h = _dhash_hex(image)
            if h:
                corpus[str(image.relative_to(res_dir))] = h
    return corpus


class UIComparator:
    """
    Level 4 — UI Screen Perceptual Comparison.

    Computes perceptual hashes of the suspicious APK's drawable resources
    (via Pillow dHash) and matches them against the reference PSB app's
    resource hash corpus. A high match rate means the app was designed to
    visually impersonate the real bank app.
    """

    def compare(self, static_result: dict, candidate: dict, work_dir: str) -> dict:
        suspicious_corpus = _image_corpus(Path(work_dir) / "apktool_out" / "res")

        output = {
            "level": "L4_UI",
            "suspicious_drawables": len(suspicious_corpus),
        }

        # Without decoded resources there is nothing to compare. Return before
        # attempting to decode the (large) reference APK so a missing apktool
        # does not add a failed subprocess per analysis.
        if not suspicious_corpus:
            output.update(status="UNAVAILABLE", ui_similarity_score=0.0,
                          classification="UNKNOWN", level_score=0, score_contribution=0)
            return output

        real_corpus = candidate.get("resource_phash_corpus") or {}

        # If a real corpus APK is available, measure its hashes on the fly.
        if not real_corpus and candidate.get("apk_path") and Path(candidate["apk_path"]).exists():
            real_corpus = self._corpus_from_apk(candidate["apk_path"])

        if not real_corpus:
            output.update({
                "status": "NO_REFERENCE",
                "ui_similarity_score": 0.0,
                "classification": "UNKNOWN",
                "level_score": 0,
                "score_contribution": 0,
            })
            return output

        real_paths = list(real_corpus.keys())
        matched = 0
        nearest: dict[str, int] = {}
        for sus_path, sus_hash in suspicious_corpus.items():
            best_dist = min(
                (_hamming(sus_hash, real_hash) for real_hash in real_corpus.values()),
                default=1000,
            )
            if best_dist <= HAMMING_MATCH_THRESHOLD:
                matched += 1
                nearest[sus_path] = best_dist

        total_real = max(len(real_paths), 1)
        similarity = round(min(1.0, matched / max(total_real, len(suspicious_corpus))) * 100.0, 2)

        output.update({
            "status": "COMPLETED",
            "ui_similarity_score": similarity,
            "matched_drawables": matched,
            "total_real_drawables": len(real_paths),
            "classification": self._classify(similarity),
            "icon_match": self._icon_match(suspicious_corpus, real_corpus),
        })
        output["level_score"] = self._tamper_score(output["classification"])
        output["score_contribution"] = round(output["level_score"] * WEIGHT, 2)
        return output

    def _classify(self, similarity: float) -> str:
        if similarity >= 90:
            return "CONFIRMED_VISUAL_CLONE"
        if similarity >= 75:
            return "HIGH_LIKELIHOOD_CLONE"
        if similarity >= 50:
            return "PARTIAL_CLONE"
        return "UNRELATED"

    def _tamper_score(self, classification: str) -> float:
        return {
            "CONFIRMED_VISUAL_CLONE": 100.0,
            "HIGH_LIKELIHOOD_CLONE": 60.0,
            "PARTIAL_CLONE": 30.0,
            "UNRELATED": 0.0,
        }.get(classification, 0.0)

    def _icon_match(self, suspicious_corpus: dict, real_corpus: dict) -> bool | None:
        """Match a suspicious launcher icon against the real app's icon names."""
        sus_icons = {p for p in suspicious_corpus if "mipmap" in p and "ic_launcher" in p.lower()}
        real_icons = {p for p in real_corpus if "mipmap" in p and "ic_launcher" in p.lower()}
        if not real_icons or not sus_icons:
            return None
        for sus_icon in sus_icons:
            if any(
                _hamming(suspicious_corpus[sus_icon], real_corpus[real_icon]) <= HAMMING_MATCH_THRESHOLD
                for real_icon in real_icons
            ):
                return True
        return False

    def _corpus_from_apk(self, apk_path: str) -> dict[str, str]:
        from pipeline.stage2_static.decompiler import Decompiler

        work = Path(apk_path).parent / "_real_ui_corpus"
        try:
            out = Decompiler(str(work)).decompile_apktool(apk_path)
        except Exception as e:
            logger.warning(f"Real corpus UI decompile failed ({apk_path}): {e}")
            return {}
        return _image_corpus(out / "res")

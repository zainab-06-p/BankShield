import shutil
import subprocess
from pathlib import Path

from loguru import logger


class Decompiler:
    """
    Wraps Apktool (smali + resources + decoded manifest) and JADX
    (Java source reconstruction). Both tools are required; JADX output is
    used for AST analysis in Stage 3.

    NOTE: Apktool is invoked WITHOUT --no-src so that the `smali` tree is
    produced — the Stage 2 string extractor greps those smali files.
    """

    def __init__(self, work_dir: str):
        self.work_dir = Path(work_dir)

    def decompile_apktool(self, apk_path: str) -> Path:
        """
        Run Apktool to extract smali, resources, and the decoded manifest.
        Returns path to the output directory.
        """
        out_dir = self.work_dir / "apktool_out"
        if out_dir.exists():
            shutil.rmtree(out_dir)

        cmd = [
            "apktool", "d",
            "--force-manifest",   # Always decode manifest
            "--output", str(out_dir),
            apk_path
        ]

        logger.info(f"Running Apktool: {' '.join(cmd)}")
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)

        if result.returncode != 0:
            raise RuntimeError(f"Apktool failed:\n{result.stderr[-2000:]}")

        logger.info(f"Apktool completed. Output: {out_dir}")
        return out_dir

    def decompile_jadx(self, apk_path: str) -> Path:
        """
        Run JADX to reconstruct Java source code.
        This is slower but needed for AST-level analysis in Stage 3.
        """
        out_dir = self.work_dir / "jadx_out"
        if out_dir.exists():
            shutil.rmtree(out_dir)

        cmd = [
            "jadx",
            "--output-dir", str(out_dir),
            "--no-res",                  # Don't export resources (Apktool does this)
            "--deobf",                   # Attempt deobfuscation
            "--show-bad-code",           # Include partially decompiled code
            "--threads-count", "4",
            apk_path
        ]

        logger.info(f"Running JADX: {' '.join(cmd)}")
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=600)

        # JADX returns non-zero even on partial success; check output dir instead
        java_files = list(out_dir.rglob("*.java")) if out_dir.exists() else []
        if not java_files:
            raise RuntimeError(f"JADX produced no Java files. Stderr:\n{result.stderr[:2000]}")

        logger.info(f"JADX completed. {len(java_files)} Java files decompiled.")
        return out_dir

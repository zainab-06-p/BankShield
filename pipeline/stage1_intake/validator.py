import zipfile
import os
from pathlib import Path
from loguru import logger


class ApkValidationError(Exception):
    pass


class ApkValidator:
    """Validates that an uploaded file is a genuine, non-corrupted APK."""

    MAX_SIZE_BYTES = 150 * 1024 * 1024   # 150 MB hard limit
    REQUIRED_ENTRIES = ["AndroidManifest.xml", "classes.dex"]

    def __init__(self, max_size_bytes: int | None = None):
        if max_size_bytes is not None:
            self.MAX_SIZE_BYTES = max_size_bytes

    def validate(self, file_path: str) -> None:
        """
        Raises ApkValidationError if the file is not a valid APK.
        A valid APK is a ZIP file containing AndroidManifest.xml and classes.dex.
        """
        path = Path(file_path)

        # 1. File existence check
        if not path.exists():
            raise ApkValidationError(f"File not found: {file_path}")

        # 2. File size check
        size = path.stat().st_size
        if size > self.MAX_SIZE_BYTES:
            raise ApkValidationError(
                f"APK exceeds maximum size: {size / 1024 / 1024:.1f} MB > "
                f"{self.MAX_SIZE_BYTES / 1024 / 1024:.0f} MB"
            )
        if size < 1024:
            raise ApkValidationError("File is too small to be a valid APK (<1 KB)")

        # 3. Byte-level container sniff (never the filename extension).
        #    A ZIP/APK starts with one of the PK local-file / empty-archive /
        #    spanned-archive signatures.
        with open(file_path, "rb") as f:
            header = f.read(4)
        if header[:4] not in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
            raise ApkValidationError(
                f"File is not an APK/ZIP. Detected signature: {header!r}"
            )

        # 4. ZIP integrity check
        try:
            with zipfile.ZipFile(file_path, 'r') as zf:
                bad_file = zf.testzip()
                if bad_file:
                    raise ApkValidationError(f"Corrupted entry in APK: {bad_file}")

                # 5. Required entry check
                entries = set(zf.namelist())
                for required in self.REQUIRED_ENTRIES:
                    if required not in entries:
                        raise ApkValidationError(
                            f"Missing required APK entry: {required}"
                        )

                # 6. Multiple DEX check (note for later stages)
                dex_count = sum(1 for e in entries if e.startswith("classes") and e.endswith(".dex"))
                logger.info(f"APK has {dex_count} DEX file(s)")

        except zipfile.BadZipFile as e:
            raise ApkValidationError(f"File is not a valid ZIP/APK: {e}")

        logger.info(f"APK validation passed: {path.name} ({size / 1024:.1f} KB)")

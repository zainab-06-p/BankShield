import re
from pathlib import Path

# Regex patterns for security-relevant strings
PATTERNS = {
    "ip_address": re.compile(
        r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
    ),
    "url_http": re.compile(
        r'https?://[^\s\'"<>]{5,200}', re.IGNORECASE
    ),
    "phone_number": re.compile(
        r'(?:\+91|91)?[6-9]\d{9}\b'
    ),
    "otp_regex": re.compile(
        r'(?i)(otp|one.time.pass|verification.code).{0,50}\d{4,8}'
    ),
    "base64_payload": re.compile(
        r'[A-Za-z0-9+/]{50,}={0,2}'  # Long base64 = potential encoded payload
    ),
    "banking_keywords": re.compile(
        r'(?i)(password|pin|cvv|card.number|account.number|netbanking|'
        r'upi|ifsc|otp|aadhaar|pan.number|balance|transfer)',
    ),
    "suspicious_commands": re.compile(
        r'(?i)(su\b|chmod|/system/bin|shell\.exec|runtime\.exec)'
    ),
}


class StringExtractor:

    def extract(self, source: str) -> dict:
        """Extract strings from smali files (or a raw APK's dex tables) and
        classify them by pattern.

        ``source`` is an apktool output directory (smali tree) or an APK
        archive, which is inspected directly when no smali tree exists.
        """
        all_strings = self._extract_smali_strings(source)
        if not all_strings and Path(source).is_file():
            all_strings = self._extract_dex_strings(source)

        findings = {pat: [] for pat in PATTERNS}
        for string in all_strings:
            for pattern_name, regex in PATTERNS.items():
                if regex.search(string):
                    findings[pattern_name].append(string)

        # Deduplicate
        for k in findings:
            findings[k] = list(set(findings[k]))[:50]  # Cap at 50 per category

        return {
            "total_strings_scanned": len(all_strings),
            "findings": findings,
            "has_suspicious_urls": len(findings["url_http"]) > 0,
            "has_ip_addresses": len(findings["ip_address"]) > 0,
            "has_otp_patterns": len(findings["otp_regex"]) > 0,
        }

    def _extract_smali_strings(self, apktool_out_dir: str) -> list[str]:
        """Extract all quoted string constants from smali files.

        Pure-Python scanner (no shell dependency): iterates smali sources and
        matches const-string / const-string/jumbo literals.
        """
        smali_dir = Path(apktool_out_dir) / "smali"
        if not smali_dir.exists():
            return []

        literal = re.compile(
            r'const-string(?:/jumbo)?\s+v\d+,\s*"((?:[^"\\]|\\.)*)"'
        )
        strings: list[str] = []
        for smali_file in smali_dir.rglob("*.smali"):
            try:
                content = smali_file.read_text(errors="ignore")
            except OSError:
                continue
            for match in literal.finditer(content):
                value = match.group(1).replace(r"\"", '"').replace(r"\\", "\\")
                if len(value) > 3:
                    strings.append(value)
        return strings

    def _extract_dex_strings(self, apk_path: str) -> list[str]:
        """Scan the APK's classes*.dex string tables for printable runs.

        Pure-Python fallback used when apktool is unavailable: mirrors smali
        const-string mining by walking the raw dex bytes and keeping printable
        ASCII runs. Capped to bound runtime on large archives.
        """
        import re as _re
        import zipfile as _zipfile

        # Modified-UTF-8 dex strings are ASCII here for all printable runs.
        dex_entry = _re.compile(r"^classes\d*\.dex$")
        strings: list[str] = []
        with _zipfile.ZipFile(apk_path) as zf:
            for name in zf.namelist():
                if not dex_entry.match(name):
                    continue
                data = zf.read(name)
                run: list[str] = []
                for byte in data:
                    if 32 <= byte <= 126:
                        run.append(chr(byte))
                    else:
                        if len(run) >= 4:
                            strings.append("".join(run))
                        run.clear()
                if len(run) >= 4:
                    strings.append("".join(run))
        return list(dict.fromkeys(strings))[:50000]

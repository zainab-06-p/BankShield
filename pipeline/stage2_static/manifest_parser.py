import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path

ANDROID_NS = "http://schemas.android.com/apk/res/android"


class ManifestParser:
    """Parse AndroidManifest.xml and extract all security-relevant fields.

    ``parse`` accepts either an apktool output directory (decoded text XML)
    or the path of an APK archive, in which case the binary
    ``AndroidManifest.xml`` is decoded in-process via androguard's AXMLPrinter
    so no external decompiler is required.
    """

    def parse(self, source: str) -> dict:
        path = Path(source)
        if path.is_dir():
            raw = (path / "AndroidManifest.xml").read_bytes()
        else:
            raw = self._decode_binary_manifest(source)
        root = ET.fromstring(raw)

        return {
            "package_name": root.get("package"),
            "version_name": root.get(f"{{{ANDROID_NS}}}versionName"),
            "version_code": root.get(f"{{{ANDROID_NS}}}versionCode"),
            "min_sdk": self._get_sdk(root, "minSdkVersion"),
            "target_sdk": self._get_sdk(root, "targetSdkVersion"),
            "permissions": self._get_permissions(root),
            "activities": self._get_components(root, "activity"),
            "services": self._get_components(root, "service"),
            "receivers": self._get_components(root, "receiver"),
            "providers": self._get_components(root, "provider"),
            "exported_components": self._get_exported(root),
            "intent_filters": self._get_intent_filters(root),
            "application_flags": self._get_app_flags(root),
        }

    def _decode_binary_manifest(self, apk_path: str) -> bytes:
        """Render a packaged (binary AXML) manifest to textual XML bytes."""
        from androguard.core.bytecodes.axml import AXMLPrinter

        with zipfile.ZipFile(apk_path) as zf:
            raw = zf.read("AndroidManifest.xml")
        xml = AXMLPrinter(raw).get_xml()
        if isinstance(xml, bytes):
            return xml
        return xml.encode("utf-8", "replace")

    def _get_sdk(self, root, attr: str) -> int:
        uses_sdk = root.find("uses-sdk")
        if uses_sdk is None:
            return 0
        val = uses_sdk.get(f"{{{ANDROID_NS}}}{attr}", "0")
        return int(val) if val.isdigit() else 0

    def _get_permissions(self, root) -> list[str]:
        return [
            e.get(f"{{{ANDROID_NS}}}name", "")
            for e in root.findall("uses-permission")
        ]

    def _get_components(self, root, tag: str) -> list[dict]:
        app = root.find("application")
        if app is None:
            return []
        components = []
        for elem in app.findall(tag):
            name = elem.get(f"{{{ANDROID_NS}}}name", "")
            exported = elem.get(f"{{{ANDROID_NS}}}exported", "false")
            components.append({
                "name": name,
                "exported": exported.lower() == "true",
                "permission": elem.get(f"{{{ANDROID_NS}}}permission"),
            })
        return components

    def _get_exported(self, root) -> list[dict]:
        """Return all components with exported=true across all types."""
        exported = []
        for tag in ["activity", "service", "receiver", "provider"]:
            for comp in self._get_components(root, tag):
                if comp["exported"]:
                    comp["type"] = tag
                    exported.append(comp)
        return exported

    def _get_intent_filters(self, root) -> list[str]:
        """Extract all action names from intent filters."""
        actions = []
        for elem in root.iter("action"):
            name = elem.get(f"{{{ANDROID_NS}}}name", "")
            if name:
                actions.append(name)
        return list(set(actions))

    def _get_app_flags(self, root) -> dict:
        app = root.find("application")
        if app is None:
            return {}
        return {
            "debuggable": app.get(f"{{{ANDROID_NS}}}debuggable", "false") == "true",
            "allow_backup": app.get(f"{{{ANDROID_NS}}}allowBackup", "true") == "true",
            "network_security_config": app.get(f"{{{ANDROID_NS}}}networkSecurityConfig"),
        }

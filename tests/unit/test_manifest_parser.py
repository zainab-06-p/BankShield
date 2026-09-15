from pathlib import Path

from pipeline.stage2_static.manifest_parser import ManifestParser

MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.bankapp" android:versionName="1.2.3" android:versionCode="12">
    <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33"/>
    <uses-permission android:name="android.permission.INTERNET"/>
    <uses-permission android:name="android.permission.READ_SMS"/>
    <application android:debuggable="true" android:allowBackup="false">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN"/>
                <category android:name="android.intent.category.LAUNCHER"/>
            </intent-filter>
        </activity>
        <service android:name=".EvilService" android:exported="false"/>
        <receiver android:name=".BootReceiver" android:exported="true"/>
        <provider android:name=".MyProvider" android:exported="false"/>
    </application>
</manifest>
"""


def test_parse_package_and_versions(tmp_path):
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text(MANIFEST)

    result = ManifestParser().parse(str(tmp_path))

    assert result["package_name"] == "com.example.bankapp"
    assert result["version_name"] == "1.2.3"
    assert result["version_code"] == "12"
    assert result["min_sdk"] == 21
    assert result["target_sdk"] == 33


def test_parse_permissions_and_components(tmp_path):
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text(MANIFEST)

    result = ManifestParser().parse(str(tmp_path))

    assert "android.permission.READ_SMS" in result["permissions"]
    assert "android.permission.INTERNET" in result["permissions"]
    assert result["activities"] == [
        {"name": ".MainActivity", "exported": True, "permission": None}
    ]
    assert result["services"] == [
        {"name": ".EvilService", "exported": False, "permission": None}
    ]


def test_exported_components_collected(tmp_path):
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text(MANIFEST)

    result = ManifestParser().parse(str(tmp_path))

    names = [(c["type"], c["name"]) for c in result["exported_components"]]
    assert ("activity", ".MainActivity") in names
    assert ("receiver", ".BootReceiver") in names
    assert len(names) == 2


def test_intent_filters_extracted(tmp_path):
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text(MANIFEST)

    result = ManifestParser().parse(str(tmp_path))

    assert "android.intent.action.MAIN" in result["intent_filters"]


def test_app_flags(tmp_path):
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text(MANIFEST)

    result = ManifestParser().parse(str(tmp_path))

    assert result["application_flags"]["debuggable"] is True
    assert result["application_flags"]["allow_backup"] is False

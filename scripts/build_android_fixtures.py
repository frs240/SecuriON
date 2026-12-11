"""Rebuild the Android test fixtures with aapt2.

The fixtures are a real APK containing a real compiled AndroidManifest.xml, so the
AXML parser is tested against the format as a build tool actually emits it. Ground
truth for the assertions is `aapt2 dump`, which is an independent implementation.

Requires an Android SDK (aapt2 + platforms/android-*/android.jar). Run:

    python scripts/build_android_fixtures.py
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "android"
SOURCE_DIR = FIXTURE_DIR / "source"
OUTPUT_APK = FIXTURE_DIR / "insecure-sample.apk"

MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.insecure">
    <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="28" />
    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.READ_CONTACTS" />
    <application
        android:debuggable="true"
        android:allowBackup="true"
        android:usesCleartextTraffic="true"
        android:label="Insecure Sample">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
        <service android:name=".SyncService" android:exported="true" android:permission="" />
        <receiver android:name=".PushReceiver" android:exported="true" />
        <provider android:name=".DataProvider" android:exported="true"
            android:grantUriPermissions="true" />
    </application>
</manifest>
"""

STRINGS = """<?xml version="1.0" encoding="utf-8"?>
<resources><string name="app_name">Insecure Sample</string></resources>
"""


def find_aapt2() -> Path | None:
    found = shutil.which("aapt2")
    if found:
        return Path(found)
    candidates: list[Path] = []
    for base in (
        Path.home() / "AppData/Local/Android/Sdk/build-tools",
        Path("/usr/lib/android-sdk/build-tools"),
        Path("/opt/android-sdk/build-tools"),
    ):
        if base.is_dir():
            candidates.extend(sorted(base.glob("*/aapt2*")))
    return candidates[-1] if candidates else None


def find_android_jar() -> Path | None:
    for base in (
        Path.home() / "AppData/Local/Android/Sdk/platforms",
        Path("/usr/lib/android-sdk/platforms"),
        Path("/opt/android-sdk/platforms"),
    ):
        if base.is_dir():
            candidates = sorted(base.glob("*/android.jar"))
            if candidates:
                return candidates[-1]
    return None


def main() -> int:
    aapt2 = find_aapt2()
    android_jar = find_android_jar()
    if aapt2 is None or android_jar is None:
        print("aapt2 or android.jar not found; install an Android SDK.", file=sys.stderr)
        return 3

    SOURCE_DIR.mkdir(parents=True, exist_ok=True)
    (SOURCE_DIR / "AndroidManifest.xml").write_text(MANIFEST, encoding="utf-8")

    with tempfile.TemporaryDirectory() as work:
        workdir = Path(work)
        (workdir / "res" / "values").mkdir(parents=True)
        (workdir / "AndroidManifest.xml").write_text(MANIFEST, encoding="utf-8")
        (workdir / "res" / "values" / "strings.xml").write_text(STRINGS, encoding="utf-8")

        compiled = workdir / "res.zip"
        steps = [
            [str(aapt2), "compile", "--dir", "res", "-o", str(compiled)],
            [
                str(aapt2),
                "link",
                "-o",
                str(workdir / "out.apk"),
                "-I",
                str(android_jar),
                "--manifest",
                "AndroidManifest.xml",
                "--min-sdk-version",
                "21",
                "--target-sdk-version",
                "28",
                str(compiled),
            ],
        ]
        for step in steps:
            completed = subprocess.run(
                step, cwd=workdir, capture_output=True, text=True, check=False
            )
            if completed.returncode != 0:
                print(f"failed: {' '.join(step)}\n{completed.stderr}", file=sys.stderr)
                return 1

        OUTPUT_APK.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(workdir / "out.apk", OUTPUT_APK)

    print(f"wrote {OUTPUT_APK.relative_to(ROOT)} using {aapt2}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

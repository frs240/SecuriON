"""Install a release-binary engine (V2.1 §4, §5, §9).

The catalog names where a release lives, not which file or digest: those change, and
guessing them is what V2.1 §5 forbids. The caller supplies the official URL and the
published checksum; this module downloads, verifies, unpacks safely, and verifies by
detecting the engine again.

The tests use in-memory archives and an injected fetcher. Nothing is downloaded and no
downloaded file is ever executed.
"""

from __future__ import annotations

import io
import os
import tarfile
import zipfile
from pathlib import Path

import pytest

from securion.engines import ENGINES_BY_ID, Detection, EngineStatus
from securion.engines.binary import (
    BinaryInstallError,
    BinaryRequest,
    install_binary,
)
from securion.engines.download import Checksum

DIGEST = Checksum("sha256", "a" * 64, "official release page")


def missing() -> Detection:
    return Detection(engine_id="gitleaks", status=EngineStatus.MISSING, detail="not found")


def available() -> Detection:
    return Detection(
        engine_id="gitleaks", status=EngineStatus.AVAILABLE, path="/x/gitleaks", version="8.0"
    )


def request(**overrides) -> BinaryRequest:
    defaults = {
        "engine_id": "gitleaks",
        "asset_url": "https://github.com/gitleaks/gitleaks/releases/download/v8.0/gitleaks.tar.gz",
        "checksum": DIGEST,
    }
    defaults.update(overrides)
    return BinaryRequest(**defaults)


def zip_bytes(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def tar_bytes(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, data in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


class FakeFetcher:
    """Writes bytes to the destination instead of downloading them."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self.calls: list[tuple[str, Path]] = []

    def __call__(self, url: str, destination: Path, *, checksum: Checksum) -> Path:
        self.calls.append((url, destination))
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(self._data)
        return destination


class TestFlowControl:
    def test_an_available_engine_is_not_installed_again(self, tmp_path: Path) -> None:
        fetcher = FakeFetcher(b"")
        outcome = install_binary(
            ENGINES_BY_ID["gitleaks"],
            request(),
            install_root=tmp_path,
            detection=available(),
            confirmed=True,
            fetch=fetcher,
        )

        assert outcome.reused
        assert fetcher.calls == []

    def test_without_consent_nothing_is_downloaded(self, tmp_path: Path) -> None:
        fetcher = FakeFetcher(b"")
        outcome = install_binary(
            ENGINES_BY_ID["gitleaks"],
            request(),
            install_root=tmp_path,
            detection=missing(),
            confirmed=False,
            fetch=fetcher,
        )

        assert fetcher.calls == []
        assert "consent" in outcome.detail.lower()
        assert not outcome.succeeded

    def test_a_dry_run_downloads_nothing(self, tmp_path: Path) -> None:
        fetcher = FakeFetcher(b"")
        outcome = install_binary(
            ENGINES_BY_ID["gitleaks"],
            request(),
            install_root=tmp_path,
            detection=missing(),
            confirmed=True,
            dry_run=True,
            fetch=fetcher,
        )

        assert fetcher.calls == []
        assert outcome.dry_run

    def test_a_download_failure_is_reported_and_leaves_nothing(self, tmp_path: Path) -> None:
        from securion.engines.download import DownloadError

        def failing(url: str, destination: Path, *, checksum: Checksum) -> Path:
            raise DownloadError("checksum mismatch")

        outcome = install_binary(
            ENGINES_BY_ID["gitleaks"],
            request(),
            install_root=tmp_path,
            detection=missing(),
            confirmed=True,
            fetch=failing,
        )

        assert outcome.status is EngineStatus.ERROR
        assert "checksum mismatch" in outcome.detail


class TestUnpacking:
    def test_a_zip_with_the_binary_is_installed(self, tmp_path: Path) -> None:
        data = zip_bytes({"gitleaks": b"#!/bin/sh\n"})
        outcome = install_binary(
            ENGINES_BY_ID["gitleaks"],
            request(asset_url="https://example.test/gitleaks.zip"),
            install_root=tmp_path,
            detection=missing(),
            confirmed=True,
            fetch=FakeFetcher(data),
            verify=available,
        )

        assert outcome.succeeded
        assert outcome.installed_path is not None
        assert outcome.installed_path.name == "gitleaks"

    def test_a_tar_with_the_binary_nested_in_a_directory(self, tmp_path: Path) -> None:
        data = tar_bytes({"gitleaks_8.0.0_linux_x64/gitleaks": b"#!/bin/sh\n"})
        outcome = install_binary(
            ENGINES_BY_ID["gitleaks"],
            request(),
            install_root=tmp_path,
            detection=missing(),
            confirmed=True,
            fetch=FakeFetcher(data),
            verify=available,
        )

        assert outcome.succeeded
        assert "gitleaks_8.0.0_linux_x64" in str(outcome.installed_path)

    def test_a_tar_that_escapes_its_directory_is_refused(self, tmp_path: Path) -> None:
        data = tar_bytes({"../../etc/passwd": b"root\n"})
        outcome = install_binary(
            ENGINES_BY_ID["gitleaks"],
            request(),
            install_root=tmp_path / "root",
            detection=missing(),
            confirmed=True,
            fetch=FakeFetcher(data),
        )

        assert outcome.status is EngineStatus.ERROR
        assert "escapes" in outcome.detail

    def test_a_zip_that_escapes_its_directory_is_refused(self, tmp_path: Path) -> None:
        data = zip_bytes({"../evil": b"x"})
        outcome = install_binary(
            ENGINES_BY_ID["gitleaks"],
            request(asset_url="https://example.test/g.zip"),
            install_root=tmp_path / "root",
            detection=missing(),
            confirmed=True,
            fetch=FakeFetcher(data),
        )

        assert outcome.status is EngineStatus.ERROR
        assert "escapes" in outcome.detail

    def test_an_unknown_container_is_refused(self, tmp_path: Path) -> None:
        outcome = install_binary(
            ENGINES_BY_ID["gitleaks"],
            request(),
            install_root=tmp_path,
            detection=missing(),
            confirmed=True,
            fetch=FakeFetcher(b"not an archive"),
        )

        assert outcome.status is EngineStatus.ERROR
        assert "neither a zip nor a tar" in outcome.detail

    def test_an_archive_without_the_binary_is_an_error_naming_what_it_looked_for(
        self, tmp_path: Path
    ) -> None:
        data = zip_bytes({"README.md": b"docs"})
        outcome = install_binary(
            ENGINES_BY_ID["gitleaks"],
            request(asset_url="https://example.test/g.zip"),
            install_root=tmp_path,
            detection=missing(),
            confirmed=True,
            fetch=FakeFetcher(data),
        )

        assert outcome.status is EngineStatus.ERROR
        assert "gitleaks" in outcome.detail
        assert "--target" in outcome.detail

    def test_extraction_into_a_subdirectory_is_honoured(self, tmp_path: Path) -> None:
        data = zip_bytes({"bin/gitleaks": b"#!/bin/sh\n", "docs/readme": b"x"})
        outcome = install_binary(
            ENGINES_BY_ID["gitleaks"],
            request(asset_url="https://example.test/g.zip", binary_subdir="bin"),
            install_root=tmp_path,
            detection=missing(),
            confirmed=True,
            fetch=FakeFetcher(data),
            verify=available,
        )

        assert outcome.succeeded
        assert outcome.installed_path.parent.name == "bin"

    def test_a_symlink_in_a_tar_is_refused(self, tmp_path: Path) -> None:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            link = tarfile.TarInfo("gitleaks")
            link.type = tarfile.SYMTYPE
            link.linkname = "/etc/passwd"
            archive.addfile(link)
        outcome = install_binary(
            ENGINES_BY_ID["gitleaks"],
            request(),
            install_root=tmp_path,
            detection=missing(),
            confirmed=True,
            fetch=FakeFetcher(buffer.getvalue()),
        )

        assert outcome.status is EngineStatus.ERROR
        assert "link" in outcome.detail.lower()


class TestVerification:
    def test_success_is_confirmed_by_detecting_again(self, tmp_path: Path) -> None:
        data = zip_bytes({"gitleaks": b"#!/bin/sh\n"})
        outcome = install_binary(
            ENGINES_BY_ID["gitleaks"],
            request(asset_url="https://example.test/g.zip"),
            install_root=tmp_path,
            detection=missing(),
            confirmed=True,
            fetch=FakeFetcher(data),
            verify=missing,
        )

        assert not outcome.succeeded
        assert "could not verify" in outcome.detail.lower()

    def test_the_installed_file_is_marked_executable(self, tmp_path: Path) -> None:
        """Windows has no executable bit; the POSIX mode is set and read on POSIX only.

        The code still calls chmod there because the same run may be installing into a
        directory shared with a POSIX host.
        """
        data = zip_bytes({"gitleaks": b"#!/bin/sh\n"})
        outcome = install_binary(
            ENGINES_BY_ID["gitleaks"],
            request(asset_url="https://example.test/g.zip"),
            install_root=tmp_path,
            detection=missing(),
            confirmed=True,
            fetch=FakeFetcher(data),
            verify=available,
        )

        assert outcome.installed_path is not None
        if os.name != "nt":
            assert outcome.installed_path.stat().st_mode & 0o111
        else:
            assert outcome.installed_path.is_file()


class TestRequestShape:
    def test_a_request_must_name_a_url_and_a_checksum(self) -> None:
        with pytest.raises(TypeError):
            BinaryRequest(engine_id="gitleaks")  # type: ignore[call-arg]

    def test_the_unpack_helper_is_reachable_for_a_direct_call(self, tmp_path: Path) -> None:
        from securion.engines.binary import _unpack

        archive = tmp_path / "a.zip"
        archive.write_bytes(zip_bytes({"f": b"x"}))

        assert _unpack(archive, tmp_path / "out").is_dir()

    def test_an_unknown_container_raises_from_unpack_directly(self, tmp_path: Path) -> None:
        from securion.engines.binary import _unpack

        archive = tmp_path / "a.bin"
        archive.write_bytes(b"junk")

        with pytest.raises(BinaryInstallError, match="neither a zip nor a tar"):
            _unpack(archive, tmp_path / "out")


class TestFailureLeavesNoTrace:
    def test_a_failed_download_removes_the_managed_directories(self, tmp_path: Path) -> None:
        """A half-made install directory would look like an engine that broke later."""
        from securion.engines.download import DownloadError

        root = tmp_path / "data" / "engines"

        def failing(url: str, destination: Path, *, checksum: Checksum) -> Path:
            destination.parent.mkdir(parents=True, exist_ok=True)
            raise DownloadError("checksum mismatch")

        install_binary(
            ENGINES_BY_ID["gitleaks"],
            request(),
            install_root=root,
            detection=missing(),
            confirmed=True,
            fetch=failing,
        )

        assert not (root / "gitleaks").exists()

    def test_another_engine_keeps_its_files(self, tmp_path: Path) -> None:
        from securion.engines.download import DownloadError

        root = tmp_path / "engines"
        (root / "semgrep").mkdir(parents=True)
        (root / "semgrep" / "keep.txt").write_text("x", encoding="utf-8")

        def failing(url: str, destination: Path, *, checksum: Checksum) -> Path:
            destination.parent.mkdir(parents=True, exist_ok=True)
            raise DownloadError("boom")

        install_binary(
            ENGINES_BY_ID["gitleaks"],
            request(),
            install_root=root,
            detection=missing(),
            confirmed=True,
            fetch=failing,
        )

        assert (root / "semgrep" / "keep.txt").is_file()
        assert not (root / "gitleaks").exists()

"""Download and checksum verification (V2.1 §4, §9).

No real network is touched: the opener is injected and serves bytes from memory. The
properties under test are the safety ones —

- a non-HTTPS URL is refused before any byte is read;
- a digest mismatch leaves no artifact behind;
- a truncated download leaves no artifact behind;
- an oversized body is abandoned rather than filling the disk;
- a checksums file that does not name the asset is an error, not a pass.
"""

from __future__ import annotations

import hashlib
from io import BytesIO
from pathlib import Path

import pytest

from securion.engines.download import (
    Checksum,
    DownloadError,
    digest_of,
    download,
    parse_checksum_file,
    require_https,
)

PAYLOAD = b"a release artifact"
DIGEST = hashlib.sha256(PAYLOAD).hexdigest()


class RecordingOpener:
    """Serves fixed bytes and remembers whether it was called."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self.calls: list[str] = []

    def __call__(self, url: str, timeout: float) -> BytesIO:
        self.calls.append(url)
        return BytesIO(self._data)


def opener_for(data: bytes) -> RecordingOpener:
    return RecordingOpener(data)


class TestHttpsOnly:
    def test_https_is_accepted(self) -> None:
        assert require_https("https://example.test/tool.tar.gz").startswith("https://")

    @pytest.mark.parametrize(
        "url", ["http://example.test/tool", "ftp://example.test/tool", "file:///etc/passwd"]
    )
    def test_other_schemes_are_refused(self, url: str) -> None:
        with pytest.raises(DownloadError, match="non-HTTPS"):
            require_https(url)

    def test_a_url_without_a_host_is_refused(self) -> None:
        with pytest.raises(DownloadError, match="no host"):
            require_https("https:///tool")

    def test_download_refuses_before_reading(self, tmp_path: Path) -> None:
        opener = opener_for(PAYLOAD)
        with pytest.raises(DownloadError):
            download(
                "http://example.test/x",
                tmp_path / "x",
                checksum=Checksum("sha256", DIGEST, "test"),
                opener=opener,
            )
        assert opener.calls == []


class TestChecksum:
    def test_a_matching_digest_keeps_the_file(self, tmp_path: Path) -> None:
        target = tmp_path / "tool.tar.gz"

        written = download(
            "https://example.test/tool.tar.gz",
            target,
            checksum=Checksum("sha256", DIGEST, "release page"),
            opener=opener_for(PAYLOAD),
        )

        assert written == target
        assert target.read_bytes() == PAYLOAD

    def test_a_mismatched_digest_keeps_nothing(self, tmp_path: Path) -> None:
        target = tmp_path / "tool.tar.gz"

        with pytest.raises(DownloadError, match="checksum mismatch"):
            download(
                "https://example.test/tool.tar.gz",
                target,
                checksum=Checksum("sha256", "0" * 64, "release page"),
                opener=opener_for(PAYLOAD),
            )

        assert not target.exists()
        assert not (tmp_path / ".tool.tar.gz.part").exists()

    def test_an_interrupted_download_keeps_nothing(self, tmp_path: Path) -> None:
        class Failing(BytesIO):
            def read(self, size: int = -1) -> bytes:  # type: ignore[override]
                raise OSError("connection reset")

        target = tmp_path / "tool.tar.gz"

        with pytest.raises(DownloadError, match="download failed"):
            download(
                "https://example.test/tool.tar.gz",
                target,
                checksum=Checksum("sha256", DIGEST, "test"),
                opener=lambda url, timeout: Failing(PAYLOAD),
            )

        assert not target.exists()
        assert not (tmp_path / ".tool.tar.gz.part").exists()

    def test_an_oversized_body_is_abandoned(self, tmp_path: Path) -> None:
        target = tmp_path / "big.bin"

        with pytest.raises(DownloadError, match="byte limit"):
            download(
                "https://example.test/big.bin",
                target,
                checksum=Checksum("sha256", DIGEST, "test"),
                opener=opener_for(b"\0" * 4096),
                max_bytes=1024,
            )

        assert not target.exists()

    def test_sha512_is_supported(self, tmp_path: Path) -> None:
        digest = hashlib.sha512(PAYLOAD).hexdigest()
        target = tmp_path / "tool"

        download(
            "https://example.test/tool",
            target,
            checksum=Checksum("sha512", digest, "test"),
            opener=opener_for(PAYLOAD),
        )

        assert target.read_bytes() == PAYLOAD

    def test_an_unsupported_algorithm_is_rejected(self) -> None:
        with pytest.raises(ValueError, match="unsupported checksum"):
            Checksum("md5", DIGEST, "test")

    def test_a_non_hex_value_is_rejected(self) -> None:
        with pytest.raises(ValueError, match="not hexadecimal"):
            Checksum("sha256", "zzzz", "test")

    def test_an_empty_value_is_rejected(self) -> None:
        with pytest.raises(ValueError, match="must not be empty"):
            Checksum("sha256", "  ", "test")


class TestDigestOf:
    def test_hashes_a_file_on_disk(self, tmp_path: Path) -> None:
        path = tmp_path / "f"
        path.write_bytes(PAYLOAD)

        assert digest_of(path) == DIGEST


class TestChecksumFile:
    def test_reads_the_common_two_column_form(self) -> None:
        text = f"{DIGEST}  tool-linux.tar.gz\n"

        checksum = parse_checksum_file(text, "tool-linux.tar.gz", source="SHA256SUMS")

        assert checksum.value == DIGEST
        assert checksum.algorithm == "sha256"
        assert checksum.source == "SHA256SUMS"

    def test_reads_the_colon_form(self) -> None:
        text = f"tool-linux.tar.gz: {DIGEST}\n"

        assert parse_checksum_file(text, "tool-linux.tar.gz", source="x").value == DIGEST

    def test_ignores_other_assets(self) -> None:
        text = f"{'a' * 64}  other.zip\n{DIGEST}  tool-linux.tar.gz\n"

        assert parse_checksum_file(text, "tool-linux.tar.gz", source="x").value == DIGEST

    def test_skips_comments_and_blank_lines(self) -> None:
        text = f"# checksums\n\n{DIGEST}  tool.tar.gz\n"

        assert parse_checksum_file(text, "tool.tar.gz", source="x").value == DIGEST

    def test_a_sha512_length_is_detected(self) -> None:
        digest = hashlib.sha512(PAYLOAD).hexdigest()
        checksum = parse_checksum_file(f"{digest}  tool.tar.gz\n", "tool.tar.gz", source="x")

        assert checksum.algorithm == "sha512"

    def test_an_absent_asset_is_an_error_not_an_empty_result(self) -> None:
        """Proceeding without a digest would install an unverified binary."""
        with pytest.raises(DownloadError, match="does not list a checksum"):
            parse_checksum_file(f"{DIGEST}  other.zip\n", "tool.tar.gz", source="SHA256SUMS")

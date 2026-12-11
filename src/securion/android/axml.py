"""Android binary XML (AXML) parser.

An APK ships `AndroidManifest.xml` in Android's compiled binary XML format, not as
text. Parsing it here means a manifest analysis needs no external tool, works
offline, and runs on any platform — which matters because the alternative
(aapt2/apktool) is a Java or native dependency many machines do not have.

Format reference (public): a sequence of chunks introduced by a `RES_XML_TYPE`
header, each chunk padded to a 4-byte boundary. String data is stored once in a
string pool and referenced by index, so attribute *names* are themselves
string-pool entries.

This parser reads; it never executes anything from the archive.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

#: Chunk types we care about.
RES_STRING_POOL_TYPE = 0x0001
RES_XML_TYPE = 0x0003
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103

#: String pool flags.
_UTF8_FLAG = 1 << 8

#: Attribute value types, from the platform's Res_value.
TYPE_NULL = 0x00
TYPE_REFERENCE = 0x01
TYPE_STRING = 0x03
TYPE_FLOAT = 0x04
TYPE_DIMENSION = 0x05
TYPE_FRACTION = 0x06
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12

ANDROID_NS = "http://schemas.android.com/apk/res/android"

#: A manifest larger than this is not something to parse in memory.
DEFAULT_MAX_BYTES = 8 * 1024 * 1024


class AxmlParseError(ValueError):
    """The bytes are not a readable binary XML document."""


@dataclass
class AxmlElement:
    """One start element from the document."""

    name: str
    line: int
    attributes: dict[str, str] = field(default_factory=dict)
    namespace: str | None = None
    children: list[AxmlElement] = field(default_factory=list)
    parent: AxmlElement | None = None

    def attr(self, name: str) -> str | None:
        """Read an attribute by local name, with or without its namespace prefix."""
        if name in self.attributes:
            return self.attributes[name]
        for key, value in self.attributes.items():
            if key.split(":", 1)[-1] == name:
                return value
        return None

    def attr_bool(self, name: str) -> bool | None:
        raw = self.attr(name)
        if raw is None:
            return None
        return raw.strip().lower() in {"true", "1"}

    def attr_int(self, name: str) -> int | None:
        raw = self.attr(name)
        if raw is None:
            return None
        text = raw.strip()
        try:
            return int(text, 16) if text.lower().startswith("0x") else int(text)
        except ValueError:
            return None

    def descendants(self, name: str | None = None) -> list[AxmlElement]:
        out: list[AxmlElement] = []
        for child in self.children:
            if name is None or child.name == name:
                out.append(child)
            out.extend(child.descendants(name))
        return out


class _Reader:
    """Bounds-checked little-endian reader over the chunk stream."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.offset = 0

    def u8(self) -> int:
        return self._unpack("<B", 1)

    def u16(self) -> int:
        return self._unpack("<H", 2)

    def u32(self) -> int:
        return self._unpack("<I", 4)

    def i32(self) -> int:
        return self._unpack("<i", 4)

    def skip(self, count: int) -> None:
        self._require(count)
        self.offset += count

    def read(self, count: int) -> bytes:
        self._require(count)
        chunk = self.data[self.offset : self.offset + count]
        self.offset += count
        return chunk

    def _unpack(self, fmt: str, size: int) -> int:
        self._require(size)
        value = struct.unpack_from(fmt, self.data, self.offset)[0]
        self.offset += size
        return int(value)

    def _require(self, count: int) -> None:
        if count < 0 or self.offset + count > len(self.data):
            raise AxmlParseError(
                f"truncated document: needed {count} byte(s) at offset {self.offset}, "
                f"only {len(self.data) - self.offset} remain"
            )


def parse_axml(data: bytes, *, max_bytes: int = DEFAULT_MAX_BYTES) -> list[AxmlElement]:
    """Parse binary XML into a list of root-level elements.

    Raises :class:`AxmlParseError` for anything that is not parseable; a manifest
    that cannot be read must be reported, never treated as empty.
    """
    if not data:
        raise AxmlParseError("no data to parse")
    if len(data) > max_bytes:
        raise AxmlParseError(f"manifest is too large: {len(data)} bytes, limit {max_bytes}")

    reader = _Reader(data)
    magic = reader.u16()
    if magic != RES_XML_TYPE:
        raise AxmlParseError(
            f"not a binary XML document: expected header 0x{RES_XML_TYPE:04x}, found 0x{magic:04x}"
        )
    reader.u16()  # header size
    total = reader.u32()  # total document size, not trusted over the real length

    strings = _read_string_pool(reader, len(data))
    roots = _read_elements(reader, strings, min(total, len(data)))
    return roots


def _read_string_pool(reader: _Reader, data_length: int) -> list[str]:
    """Read the string pool that all names and values index into.

    Leaves the cursor at the end of the pool chunk, so the element walk starts on
    the next chunk rather than inside the string data.
    """
    chunk_start = reader.offset
    type_id = reader.u16()
    if type_id != RES_STRING_POOL_TYPE:
        raise AxmlParseError(
            "binary XML has no string pool as its first chunk; without it every "
            "name and value index is meaningless"
        )
    reader.u16()  # header size, always 28 for this chunk
    chunk_size = reader.u32()
    string_count = reader.u32()
    _style_count = reader.u32()
    flags = reader.u32()
    strings_start = reader.u32()
    _styles_start = reader.u32()

    if chunk_size < 28:
        raise AxmlParseError(f"string pool declares size {chunk_size}")
    end_of_chunk = chunk_start + chunk_size
    if end_of_chunk > data_length:
        raise AxmlParseError("string pool extends past the end of the document")

    offsets = [reader.u32() for _ in range(string_count)]
    base = chunk_start + strings_start
    utf8 = bool(flags & _UTF8_FLAG)

    out: list[str] = []
    for offset in offsets:
        position = base + offset
        if position >= data_length:
            raise AxmlParseError(f"string offset {offset} is outside the document")
        try:
            out.append(_read_string(reader.data, position, utf8))
        except (IndexError, UnicodeDecodeError) as exc:
            raise AxmlParseError(f"unreadable string at offset {offset}: {exc}") from exc

    reader.offset = end_of_chunk
    return out


def _read_string(data: bytes, position: int, utf8: bool) -> str:
    """Read one length-prefixed string from the pool."""
    if utf8:
        _utf16_len, cursor = _varint(data, position)
        byte_len, cursor = _varint(data, cursor)
        raw = data[cursor : cursor + byte_len]
        return raw.decode("utf-8", errors="replace")
    length = struct.unpack_from("<H", data, position)[0]
    if length & 0x8000:  # high bit means a longer, 4-byte length follows
        length = ((length & 0x7FFF) << 16) | struct.unpack_from("<H", data, position + 2)[0]
        start = position + 4
    else:
        start = position + 2
    raw = data[start : start + length * 2]
    return raw.decode("utf-16-le", errors="replace")


def _varint(data: bytes, position: int) -> tuple[int, int]:
    value = data[position]
    cursor = position + 1
    if value & 0x80:
        value = ((value & 0x7F) << 8) | data[cursor]
        cursor += 1
    return value, cursor


def _read_elements(reader: _Reader, strings: list[str], limit: int) -> list[AxmlElement]:
    """Walk the chunk stream, building the element tree from start/end tags."""
    roots: list[AxmlElement] = []
    stack: list[AxmlElement] = []

    while reader.offset + 8 <= limit:
        chunk_start = reader.offset
        chunk_type = reader.u16()
        reader.u16()  # header size
        chunk_size = reader.u32()
        if chunk_size < 8:
            raise AxmlParseError(f"chunk at {chunk_start} declares size {chunk_size}")
        end_of_chunk = chunk_start + chunk_size
        if end_of_chunk > limit:
            raise AxmlParseError(
                f"chunk at {chunk_start} ends at {end_of_chunk}, past the document end at {limit}"
            )

        if chunk_type == RES_XML_START_ELEMENT_TYPE:
            element = _read_start_element(reader, strings)
            element.parent = stack[-1] if stack else None
            if stack:
                stack[-1].children.append(element)
            else:
                roots.append(element)
            stack.append(element)
        elif chunk_type == RES_XML_END_ELEMENT_TYPE and stack:
            stack.pop()

        # Always advance to the declared end. Individual readers must not leave the
        # cursor past it, and this keeps an unknown chunk type harmless.
        if reader.offset > end_of_chunk:
            raise AxmlParseError(
                f"chunk at {chunk_start} was over-read: cursor {reader.offset} "
                f"beyond its end {end_of_chunk}"
            )
        reader.offset = end_of_chunk

    if stack:
        raise AxmlParseError(
            f"{len(stack)} element(s) were never closed, starting with {stack[-1].name!r}"
        )
    return roots


def _read_start_element(reader: _Reader, strings: list[str]) -> AxmlElement:
    # Line in the original source XML. This is what lets a finding point at
    # AndroidManifest.xml:<line> the way aapt2 does.
    line = reader.i32()
    reader.u32()  # comment index, unused
    reader.i32()  # namespace index; the extension carries the real namespace
    name_index = reader.i32()
    reader.u16()  # attribute start offset
    reader.u16()  # attribute size
    attribute_count = reader.u16()
    reader.u16()  # id attribute index
    reader.u16()  # class attribute index
    reader.u16()  # style attribute index

    return _build_element(reader, strings, name_index, attribute_count, line)


def _build_element(
    reader: _Reader, strings: list[str], name_index: int, attribute_count: int, line: int
) -> AxmlElement:
    name = _string_at(strings, name_index, "element name")
    attributes: dict[str, str] = {}
    for _ in range(attribute_count):
        namespace_index = reader.i32()
        attribute_name_index = reader.i32()
        reader.i32()  # raw value index
        value_size = reader.u16()
        reader.u8()  # res0
        value_type = reader.u8()
        value_data = reader.u32()

        attribute_name = _string_at(strings, attribute_name_index, "attribute name")
        prefix = None
        if namespace_index >= 0:
            namespace = _string_at(
                strings, namespace_index, "attribute namespace", allow_missing=True
            )
            if namespace == ANDROID_NS:
                prefix = "android"
        key = f"{prefix}:{attribute_name}" if prefix else attribute_name
        attributes[key] = _format_value(value_type, value_data, strings)
        if value_size != 8:
            # Unknown layouts are not fatal, but silence would be: record it so a
            # future format change surfaces as a parse problem rather than wrong data.
            raise AxmlParseError(
                f"attribute {attribute_name!r} declares an unexpected value size "
                f"{value_size}; the parser may be out of date"
            )

    return AxmlElement(name=name, line=line, attributes=attributes)


def _string_at(strings: list[str], index: int, what: str, *, allow_missing: bool = False) -> str:
    if index < 0:
        if allow_missing:
            return ""
        raise AxmlParseError(f"{what} index {index} is negative")
    if index >= len(strings):
        raise AxmlParseError(
            f"{what} index {index} is outside the string pool of {len(strings)} entries"
        )
    return strings[index]


def _format_value(value_type: int, data: int, strings: list[str]) -> str:
    if value_type == TYPE_STRING:
        return _string_at(strings, data, "attribute value")
    if value_type == TYPE_INT_BOOLEAN:
        return "true" if data != 0 else "false"
    if value_type == TYPE_INT_DEC:
        return str(data)
    if value_type == TYPE_INT_HEX:
        return f"0x{data:x}"
    if value_type == TYPE_REFERENCE:
        return f"@{data:#010x}"
    if value_type == TYPE_NULL:
        return ""
    if value_type == TYPE_FLOAT:
        return repr(struct.unpack("<f", struct.pack("<I", data))[0])
    if value_type == TYPE_DIMENSION:
        return f"{data}dimension"
    if value_type == TYPE_FRACTION:
        return f"{data}fraction"
    return f"<type 0x{value_type:02x}: {data}>"


__all__ = [
    "ANDROID_NS",
    "DEFAULT_MAX_BYTES",
    "AxmlElement",
    "AxmlParseError",
    "parse_axml",
]

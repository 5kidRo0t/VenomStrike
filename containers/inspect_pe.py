import pefile
import json
import sys
import struct
from datetime import datetime, timezone
class InvalidPEError(ValueError):
    pass


def clr_kind(pe):
    """Classify the on-disk CLR header without loading managed code."""
    index = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]
    entries = getattr(pe.OPTIONAL_HEADER, "DATA_DIRECTORY", [])
    if len(entries) <= index:
        return "none" if pe.OPTIONAL_HEADER.NumberOfRvaAndSizes <= index else "unknown"
    entry = entries[index]
    rva, size = entry.VirtualAddress, entry.Size
    if not rva and not size:
        return "none"
    if not rva or size < 72:
        return "unknown"
    try:
        # Fixed-size reads only. Do not trust the directory's claimed size.
        header = pe.get_data(rva, 72)
        if len(header) != 72:
            return "unknown"
        cb, _, _, metadata_rva, metadata_size, flags = struct.unpack_from("<IHHIII", header)
        if not (72 <= cb <= size) or not metadata_rva or metadata_size < 16:
            return "unknown"
        if pe.get_data(metadata_rva, 4) != b"BSJB":
            return "unknown"
        # IL-only binaries can be skipped. Mixed/native or precompiled CLR
        # images are not assumed incompatible before consulting the engine.
        managed_native_rva, managed_native_size = struct.unpack_from("<II", header, 64)
        if flags & 1 and not flags & (4 | 16) and not (managed_native_rva or managed_native_size):
            return "il_only"
        return "mixed_or_native"
    except (pefile.PEFormatError, struct.error, ValueError, OverflowError, IndexError):
        return "unknown"


def inspect_pe(sample):
    try:
        pe = pefile.PE(str(sample), fast_load=True)
    except pefile.PEFormatError as error:
        raise InvalidPEError("The submitted file is not a valid PE.") from error
    try:
        magic = pe.OPTIONAL_HEADER.Magic
        if magic not in (0x10B, 0x20B):
            raise InvalidPEError("Unsupported PE optional header.")
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        machine = pe.FILE_HEADER.Machine
        timestamp = pe.FILE_HEADER.TimeDateStamp
        return {
            "architecture": {0x14c: "x86", 0x8664: "x64", 0xaa64: "ARM64", 0x1c4: "ARM"}.get(machine, f"0x{machine:04x}"),
            "clr": clr_kind(pe),
            "format": "PE32+" if magic == 0x20B else "PE32",
            "type": "DLL" if pe.is_dll() else "EXE" if pe.is_exe() else "PE",
            "imphash": pe.get_imphash() or None,
            "timestamp": timestamp,
            "timestamp_utc": datetime.fromtimestamp(timestamp, timezone.utc).isoformat(),
            "sections": [{"name": section.Name.rstrip(b"\0").decode("ascii", errors="replace"),
                          "virtual_address": section.VirtualAddress,
                          "virtual_size": section.Misc_VirtualSize,
                          "raw_size": section.SizeOfRawData,
                          "entropy": round(section.get_entropy(), 4)} for section in pe.sections],
            "warnings": pe.get_warnings(),
        }
    finally:
        pe.close()


if __name__ == '__main__':
    try:
        print(json.dumps({'pe': inspect_pe(sys.argv[1])}, allow_nan=False))
    except InvalidPEError as exc:
        print(json.dumps({'invalid': str(exc)}))

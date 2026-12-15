import pefile
import json
import sys
from datetime import datetime, timezone
class InvalidPEError(ValueError):
    pass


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

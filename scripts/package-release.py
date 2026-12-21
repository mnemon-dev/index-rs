#!/usr/bin/env python3
"""Deterministic release packager and binary/archive contract verifier for mnemon-index."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
from pathlib import Path
import struct
import sys
import tarfile
import zipfile


VALID_OS = ("darwin", "linux", "windows")
VALID_ARCH = ("amd64", "arm64")
MAX_ARCHIVE_BYTES = 64 << 20  # Must fit mneko's 64 MiB LimitReader


def verify_macho(data: bytes, arch: str) -> None:
    if len(data) < 32:
        raise ValueError("Mach-O binary too small")
    magic, cputype, _cpusubtype, _filetype, ncmds, _sizeofcmds, _flags, _reserved = (
        struct.unpack_from("<IIIIIIII", data, 0)
    )
    if magic != 0xFEEDFACF:
        raise ValueError(f"Expected 64-bit Mach-O magic 0xFEEDFACF, got 0x{magic:08X}")
    expected_cpu = 0x01000007 if arch == "amd64" else 0x0100000C
    if cputype != expected_cpu:
        raise ValueError(
            f"Mach-O cputype mismatch for {arch}: expected 0x{expected_cpu:08X}, got 0x{cputype:08X}"
        )

    dylib_cmds = {0xC, 0x80000018, 0x8000001F, 0x20}
    forbidden = ("lzma", "bz2", "zstd", "sqlite", "/opt/homebrew", "/usr/local")
    allowed_prefixes = ("/usr/lib/", "/System/Library/Frameworks/")
    off = 32
    dylibs: list[str] = []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmdsize < 8 or off + cmdsize > len(data):
            raise ValueError("Malformed Mach-O load command")
        if cmd in dylib_cmds:
            name_off = struct.unpack_from("<I", data, off + 8)[0]
            raw = data[off + name_off : off + cmdsize].split(b"\x00", 1)[0]
            name = raw.decode("utf-8", errors="replace")
            dylibs.append(name)
            lower = name.lower()
            if any(tok in lower for tok in forbidden):
                raise ValueError(f"Forbidden dynamic library linked on macOS: {name}")
            if not name.startswith(allowed_prefixes):
                raise ValueError(f"Non-system dynamic library linked on macOS: {name}")
        off += cmdsize
    print(f"[verify] Mach-O ({arch}) linked system dylibs: {dylibs}", file=sys.stderr)


def verify_elf_static_musl(data: bytes, arch: str) -> None:
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ValueError("Expected 64-bit ELF binary")
    if data[4] != 2 or data[5] != 1:
        raise ValueError("Expected ELFCLASS64 little-endian binary")
    (
        _e_type,
        e_machine,
        _e_version,
        _e_entry,
        e_phoff,
        e_shoff,
        _e_flags,
        _e_ehsize,
        e_phentsize,
        e_phnum,
        e_shentsize,
        e_shnum,
        _e_shstrndx,
    ) = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
    expected_machine = 62 if arch == "amd64" else 183
    if e_machine != expected_machine:
        raise ValueError(
            f"ELF e_machine mismatch for {arch}: expected {expected_machine}, got {e_machine}"
        )

    def check_dynamic_table(offset: int, size: int) -> None:
        end = min(offset + size, len(data))
        pos = offset
        while pos + 16 <= end:
            d_tag, d_val = struct.unpack_from("<qQ", data, pos)
            if d_tag == 0:
                break
            if d_tag == 1:  # DT_NEEDED
                raise ValueError(
                    f"ELF binary is not purely static: found DT_NEEDED entry (strtab offset {d_val})"
                )
            pos += 16

    for i in range(e_phnum):
        ph_off = e_phoff + i * e_phentsize
        p_type, _p_flags, p_offset, _p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_align = (
            struct.unpack_from("<IIQQQQQQ", data, ph_off)
        )
        if p_type == 3:  # PT_INTERP
            interp = data[p_offset : p_offset + p_filesz].split(b"\x00", 1)[0]
            raise ValueError(
                f"Expected static musl ELF without PT_INTERP, found interpreter {interp!r}"
            )
        if p_type == 2:  # PT_DYNAMIC
            check_dynamic_table(p_offset, p_filesz)

    for i in range(e_shnum):
        sh_off = e_shoff + i * e_shentsize
        _sh_name, sh_type, _sh_flags, _sh_addr, sh_offset, sh_size = struct.unpack_from(
            "<IIQQQQ", data, sh_off
        )
        if sh_type == 6:  # SHT_DYNAMIC
            check_dynamic_table(sh_offset, sh_size)

    print(f"[verify] Static ELF64 ({arch}) verified: 0 DT_NEEDED, no PT_INTERP", file=sys.stderr)


def verify_pe_windows(data: bytes, arch: str) -> None:
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("Expected PE MZ header")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError("Missing PE\\0\\0 signature")
    machine, num_sections, _ts, _sym_ptr, _num_syms, opt_hdr_size, _chars = (
        struct.unpack_from("<HHIIIHH", data, pe_off + 4)
    )
    expected_machine = 0x8664 if arch == "amd64" else 0xAA64
    if machine != expected_machine:
        raise ValueError(
            f"PE Machine mismatch for {arch}: expected 0x{expected_machine:04X}, got 0x{machine:04X}"
        )

    opt_off = pe_off + 24
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != 0x20B:
        raise ValueError(f"Expected PE32+ magic 0x20B, got 0x{magic:04X}")

    num_rva = struct.unpack_from("<I", data, opt_off + 108)[0]
    sec_table_off = opt_off + opt_hdr_size
    sections: list[tuple[int, int, int]] = []
    for i in range(num_sections):
        s_off = sec_table_off + i * 40
        _name, virt_size, virt_addr, raw_size, raw_ptr = struct.unpack_from(
            "<8sIIII", data, s_off
        )
        span = max(virt_size, raw_size)
        sections.append((virt_addr, span, raw_ptr))

    def rva_to_offset(rva: int) -> int:
        for virt_addr, span, raw_ptr in sections:
            if virt_addr <= rva < virt_addr + span:
                return raw_ptr + (rva - virt_addr)
        raise ValueError(f"Unable to map PE RVA 0x{rva:X} to file offset")

    dlls: list[str] = []
    forbidden = ("vcruntime", "msvcp", "lzma", "bz2", "zstd", "sqlite")
    if num_rva >= 2:
        imp_rva, imp_size = struct.unpack_from("<II", data, opt_off + 120)
        if imp_rva and imp_size:
            desc_off = rva_to_offset(imp_rva)
            while desc_off + 20 <= len(data):
                oft, td, fwd, name_rva, ft = struct.unpack_from("<IIIII", data, desc_off)
                if (oft, td, fwd, name_rva, ft) == (0, 0, 0, 0, 0):
                    break
                name_off = rva_to_offset(name_rva)
                raw_name = data[name_off:].split(b"\x00", 1)[0]
                dll_name = raw_name.decode("ascii", errors="replace")
                dlls.append(dll_name)
                lower = dll_name.lower()
                if any(tok in lower for tok in forbidden):
                    raise ValueError(f"Forbidden DLL dependency in Windows binary: {dll_name}")
                desc_off += 20

    print(f"[verify] PE32+ ({arch}) imported system DLLs: {dlls}", file=sys.stderr)


def verify_binary(data: bytes, os_name: str, arch: str) -> None:
    if os_name == "darwin":
        verify_macho(data, arch)
    elif os_name == "linux":
        verify_elf_static_musl(data, arch)
    elif os_name == "windows":
        verify_pe_windows(data, arch)
    else:
        raise ValueError(f"Unsupported OS: {os_name}")


def collect_entries(
    repo_root: Path, exe_name: str, binary_bytes: bytes
) -> list[tuple[str, bytes, int]]:
    entries: list[tuple[str, bytes, int]] = []
    seen: set[str] = set()

    def add(arcname: str, content: bytes, mode: int) -> None:
        if "\\" in arcname or arcname.startswith(("./", "/")):
            raise ValueError(f"Invalid archive member name: {arcname!r}")
        if arcname in seen:
            raise ValueError(f"Duplicate archive member name: {arcname!r}")
        seen.add(arcname)
        entries.append((arcname, content, mode))

    add(exe_name, binary_bytes, 0o755)

    for license_name in ("LICENSE", "LICENSE.memory-agent", "LICENSE.v8"):
        path = repo_root / license_name
        if not path.is_file():
            raise FileNotFoundError(f"Missing required license file: {path}")
        add(license_name, path.read_bytes(), 0o644)

    readme_src = repo_root / "docs" / "index-README.md"
    if not readme_src.is_file():
        readme_src = repo_root / "README.md"
    if not readme_src.is_file():
        raise FileNotFoundError("Missing docs/index-README.md and README.md")
    add("README.md", readme_src.read_bytes(), 0o644)

    docs_dir = repo_root / "docs"
    if docs_dir.is_dir():
        for md in sorted(docs_dir.glob("*.md")):
            if md.name not in seen:
                add(md.name, md.read_bytes(), 0o644)
        zh_dir = docs_dir / "zh"
        if zh_dir.is_dir():
            for md in sorted(zh_dir.glob("*.md")):
                add(f"zh/{md.name}", md.read_bytes(), 0o644)

    changelog = repo_root / "CHANGELOG.md"
    if changelog.is_file():
        add("CHANGELOG.md", changelog.read_bytes(), 0o644)

    return entries


def write_and_verify_tar_gz(
    out_path: Path, entries: list[tuple[str, bytes, int]], exe_name: str, binary_bytes: bytes
) -> None:
    with out_path.open("wb") as raw_f:
        with gzip.GzipFile(
            filename="", mode="wb", fileobj=raw_f, compresslevel=9, mtime=0
        ) as gz_f:
            with tarfile.open(mode="w", fileobj=gz_f, format=tarfile.USTAR_FORMAT) as tf:
                for arcname, content, mode in entries:
                    ti = tarfile.TarInfo(name=arcname)
                    ti.size = len(content)
                    ti.mtime = 0
                    ti.mode = mode
                    ti.type = tarfile.REGTYPE
                    ti.uid = 0
                    ti.gid = 0
                    ti.uname = ""
                    ti.gname = ""
                    tf.addfile(ti, io.BytesIO(content))

    size = out_path.stat().st_size
    if size <= 0 or size > MAX_ARCHIVE_BYTES:
        raise ValueError(f"Archive size {size} out of bounds (1..{MAX_ARCHIVE_BYTES})")

    found_exe = False
    with tarfile.open(out_path, mode="r:gz") as tf:
        for member in tf.getmembers():
            if member.name.startswith(("./", "/")):
                raise ValueError(f"Non-flat tar member name: {member.name!r}")
            if member.name == exe_name:
                if not member.isfile() or member.type != tarfile.REGTYPE:
                    raise ValueError(f"{exe_name} is not a regular tar file entry")
                if (member.mode & 0o777) != 0o755:
                    raise ValueError(f"{exe_name} mode expected 0755, got {oct(member.mode)}")
                extracted_f = tf.extractfile(member)
                if extracted_f is None or extracted_f.read() != binary_bytes:
                    raise ValueError(f"Extracted {exe_name} payload mismatch in {out_path.name}")
                found_exe = True
    if not found_exe:
        raise ValueError(f"Flat root executable {exe_name!r} missing from {out_path.name}")


def write_and_verify_zip(
    out_path: Path, entries: list[tuple[str, bytes, int]], exe_name: str, binary_bytes: bytes
) -> None:
    with zipfile.ZipFile(
        out_path, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=9
    ) as zf:
        for arcname, content, mode in entries:
            zi = zipfile.ZipInfo(filename=arcname, date_time=(1980, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.create_system = 3
            zi.external_attr = ((0o100000 | mode) & 0xFFFF) << 16
            zf.writestr(zi, content)

    size = out_path.stat().st_size
    if size <= 0 or size > MAX_ARCHIVE_BYTES:
        raise ValueError(f"Archive size {size} out of bounds (1..{MAX_ARCHIVE_BYTES})")

    with zipfile.ZipFile(out_path, mode="r") as zf:
        for name in zf.namelist():
            if name.startswith(("./", "/")) or "\\" in name:
                raise ValueError(f"Non-flat zip member name: {name!r}")
        with zf.open(exe_name, mode="r") as ef:
            if ef.read() != binary_bytes:
                raise ValueError(f"Extracted {exe_name} payload mismatch in {out_path.name}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True, help="Release version without 'v' (e.g. 1.0.0)")
    parser.add_argument("--os", dest="os_name", required=True, choices=VALID_OS)
    parser.add_argument("--arch", required=True, choices=VALID_ARCH)
    parser.add_argument("--binary", required=True, help="Path to compiled mnemon-index binary")
    parser.add_argument("--out-dir", default="dist", help="Output directory for release archive")
    parser.add_argument(
        "--repo-root",
        default=str(Path(__file__).resolve().parents[1]),
        help="Repository root containing LICENSE and docs/",
    )
    args = parser.parse_args()

    version = args.version.strip()
    if not version or version.startswith("v"):
        raise SystemExit(f"ERROR: --version must not be empty or start with 'v': {version!r}")

    binary_path = Path(args.binary)
    if not binary_path.is_file():
        raise SystemExit(f"ERROR: binary does not exist: {binary_path}")
    binary_bytes = binary_path.read_bytes()
    if not binary_bytes:
        raise SystemExit(f"ERROR: binary is empty: {binary_path}")

    verify_binary(binary_bytes, args.os_name, args.arch)

    repo_root = Path(args.repo_root).resolve()
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    is_windows = args.os_name == "windows"
    exe_name = "mnemon-index.exe" if is_windows else "mnemon-index"
    ext = ".zip" if is_windows else ".tar.gz"
    archive_name = f"mnemon-index_{version}_{args.os_name}_{args.arch}{ext}"
    out_path = out_dir / archive_name

    entries = collect_entries(repo_root, exe_name, binary_bytes)
    if is_windows:
        write_and_verify_zip(out_path, entries, exe_name, binary_bytes)
    else:
        write_and_verify_tar_gz(out_path, entries, exe_name, binary_bytes)

    digest = hashlib.sha256(out_path.read_bytes()).hexdigest()
    print(f"{digest}  {archive_name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

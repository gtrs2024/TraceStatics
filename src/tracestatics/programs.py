"""Inspect Windows programs: how they are built, what their functions allow, who signed them.

The structure is read by the YARA engine, which is written in a memory-safe language. This
module only judges what it found. Like every parser here, it runs in the isolated worker.
"""

import re
import struct
from collections.abc import Iterator
from datetime import datetime
from typing import Any

import yara_x

from tracestatics import hidden
from tracestatics.context import DocumentContext
from tracestatics.findings import Severity

MAX_SECTIONS = 96  # Windows itself refuses more.
MAX_NAMED_FUNCTIONS = 6
FEW_FUNCTIONS = 12
PACKED_CODE_ENTROPY = 7.2
MIN_CODE_BYTES = 1024

PACKED = (
    "packed_program",
    "Program that is mostly compressed or encrypted",
    Severity.LOW,
    "Its real content only appears when it runs. Malware does this to avoid inspection, and "
    "installers do it to save space.",
)

_CAN_RUN, _CAN_WRITE = 0x20000000, 0x80000000
_DEBUG_DIRECTORY, _REPEATABLE_BUILD = 6, 16
_DELPHI_DATE = 0x2A425E19  # Old Delphi versions wrote this one moment into every program.

_MACHINES = {
    "MACHINE_I386": "32-bit Windows",
    "MACHINE_AMD64": "64-bit Windows",
    "MACHINE_ARM64": "64-bit Windows on ARM",
    "MACHINE_ARMNT": "32-bit Windows on ARM",
    "MACHINE_ARM": "32-bit Windows on ARM",
    "MACHINE_IA64": "Windows on Itanium",
}
_SUBSYSTEMS = {
    "SUBSYSTEM_WINDOWS_GUI": "opens windows",
    "SUBSYSTEM_WINDOWS_CUI": "runs in a text console",
    "SUBSYSTEM_NATIVE": "driver or system component",
}

# What a program may do, by the Windows functions it asks for. Most programs ask for
# several of these, so the list is context and never a verdict.
_ABILITIES = {
    "Use the internet": """InternetOpen InternetOpenUrl InternetConnect HttpOpenRequest
        HttpSendRequest InternetReadFile WinHttpOpen WinHttpConnect WinHttpSendRequest
        URLDownloadToFile URLDownloadToCacheFile WSAStartup WSASocket socket connect send recv
        DnsQuery FtpPutFile FtpGetFile""",
    "Start other programs": """CreateProcess CreateProcessAsUser CreateProcessWithLogon
        ShellExecute ShellExecuteEx WinExec""",
    "Reach into other programs": """OpenProcess ReadProcessMemory WriteProcessMemory
        VirtualAllocEx VirtualProtectEx CreateRemoteThread CreateRemoteThreadEx QueueUserAPC
        SetThreadContext NtUnmapViewOfSection ZwUnmapViewOfSection NtCreateThreadEx""",
    "Watch the keyboard": "SetWindowsHookEx GetAsyncKeyState RegisterRawInputDevices",
    "Read the clipboard": "GetClipboardData SetClipboardViewer AddClipboardFormatListener",
    "Change the registry": "RegSetValue RegSetValueEx RegCreateKey RegCreateKeyEx",
    "Install or start services": "CreateService StartService ChangeServiceConfig",
    "Encrypt or decrypt": """CryptEncrypt CryptDecrypt BCryptEncrypt BCryptDecrypt
        CryptProtectData CryptUnprotectData""",
    "Raise its own permissions": "AdjustTokenPrivileges ImpersonateLoggedOnUser",
    "Notice that it is being examined": """CheckRemoteDebuggerPresent
        NtQueryInformationProcess""",
}
_ABILITY_OF = {name: group for group, names in _ABILITIES.items() for name in names.split()}

# Section names that packing tools leave behind. UPX has a YARA rule of its own.
_PROTECTORS = {
    ".themida": "Themida",
    ".winlice": "WinLicense",
    ".vmp0": "VMProtect",
    ".vmp1": "VMProtect",
    ".vmp2": "VMProtect",
    ".enigma1": "Enigma Protector",
    ".enigma2": "Enigma Protector",
}
_PACKERS = {
    ".aspack": "ASPack",
    ".adata": "ASPack",
    ".mpress1": "MPRESS",
    ".mpress2": "MPRESS",
    ".petite": "Petite",
    ".nsp0": "NsPack",
    ".nsp1": "NsPack",
    "pec1": "PECompact",
    "pec2": "PECompact",
    ".mew": "MEW",
}

# Names that belong to Windows itself. A stranger with one of them hopes to be overlooked.
_WINDOWS_NAMES = frozenset(
    """svchost.exe lsass.exe csrss.exe smss.exe wininit.exe winlogon.exe services.exe
    explorer.exe spoolsv.exe taskhost.exe taskhostw.exe dllhost.exe conhost.exe rundll32.exe
    regsvr32.exe runtimebroker.exe searchindexer.exe sihost.exe ctfmon.exe dwm.exe lsm.exe
    userinit.exe wmiprvse.exe taskmgr.exe cmd.exe powershell.exe""".split()
)
# Windows tools that attackers copy under another name, so that nothing notices them.
_ABUSED_TOOLS = frozenset(
    """cmd.exe powershell.exe pwsh.dll rundll32.exe regsvr32.exe mshta.exe wscript.exe
    cscript.exe certutil.exe bitsadmin.exe msbuild.exe installutil.exe wmic.exe psexec.c
    psexesvc.exe schtasks.exe""".split()
)

_VERSION_NAMES = {
    "ProductName": "Product",
    "FileDescription": "Description",
    "CompanyName": "Company",
    "LegalCopyright": "Copyright",
    "OriginalFilename": "Original name",
    "FileVersion": "File version",
}


def inspect_pe(data: bytes, name: str, context: DocumentContext) -> None:
    """`name` is the file's own name, or empty for a program that has none."""
    program = yara_x.Module("pe").invoke(data)
    if not program or not program.get("is_pe"):
        context.not_covered("The structure of a Windows program could not be read.")
        return
    context.describe("Runs on", _platform(program))
    _identity(program, name, context)
    _build_date(program, data, context)
    _signature(program, context)
    _sections(program, data, context)
    _functions(program, context)


def _platform(program: dict[str, Any]) -> str:
    machine = _MACHINES.get(program.get("machine", ""), "An unusual processor")
    kind = _SUBSYSTEMS.get(program.get("subsystem", ""))
    return f"{machine}, {kind}" if kind else machine


# --- Who it claims to be ----------------------------------------------------------------


def _identity(program: dict[str, Any], name: str, context: DocumentContext) -> None:
    claims = {key: str(value).strip() for key, value in program.get("version_info", {}).items()}
    for key, label in _VERSION_NAMES.items():
        context.describe(label, claims.get(key))
    if path := program.get("pdb_path"):
        context.describe("Built from", _text(path))

    company = claims.get("CompanyName", "")
    original = claims.get("OriginalFilename", "").lower().removesuffix(".mui")
    own_name = name.lower()
    if own_name in _WINDOWS_NAMES and not company.lower().startswith("microsoft"):
        context.add(
            "imitates_windows_program",
            "Named like a part of Windows, but not from Microsoft",
            Severity.MEDIUM,
            "Malware takes the name of a Windows program so that nobody questions it. The real "
            "one names Microsoft as its maker.",
            [
                context.here(f"File name: {name}"),
                context.here(f"Company it names: {company or 'none'}"),
            ],
        )
    elif (
        original in _ABUSED_TOOLS
        and own_name
        and own_name.rpartition(".")[0] != original.rpartition(".")[0]
    ):
        context.add(
            "renamed_windows_tool",
            "Windows tool under another name",
            Severity.MEDIUM,
            "Attackers copy Windows' own tools under a new name to get past rules that watch for "
            "them. An administrator may also have renamed it.",
            [
                context.here(f"File name: {name}"),
                context.here(f"Original name: {claims['OriginalFilename']}"),
            ],
        )


def _build_date(program: dict[str, Any], data: bytes, context: DocumentContext) -> None:
    built = program.get("timestamp")
    if not isinstance(built, datetime) or not built.timestamp():
        context.describe("Build date", "Not recorded")
    elif _is_repeatable(program, data):
        # The field then holds part of a hash. Read as a date, it is often far in the future.
        context.describe("Build date", "Left out on purpose, so that the build can be repeated")
    elif int(built.timestamp()) == _DELPHI_DATE:
        context.describe("Build date", "Not known. Old Delphi versions write one fixed date")
    else:
        context.describe("Built", _iso(built))


def _is_repeatable(program: dict[str, Any], data: bytes) -> bool:
    directories = program.get("data_directories", [])
    if len(directories) <= _DEBUG_DIRECTORY:
        return False
    entry = directories[_DEBUG_DIRECTORY]
    start = _file_offset(program, entry["virtual_address"])
    if start is None:
        return False
    for index in range(min(entry["size"] // 28, 32)):
        position = start + 28 * index + 12
        if position + 4 > len(data):
            return False
        if struct.unpack_from("<I", data, position)[0] == _REPEATABLE_BUILD:
            return True
    return False


def _file_offset(program: dict[str, Any], address: int) -> int | None:
    for section in program.get("sections", []):
        size = max(section["virtual_size"], section["raw_data_size"])
        if section["virtual_address"] <= address < section["virtual_address"] + size:
            return address - section["virtual_address"] + section["raw_data_offset"]
    return None


# --- Who signed it ----------------------------------------------------------------------


def _signature(program: dict[str, Any], context: DocumentContext) -> None:
    signatures = program.get("signatures", [])
    if not signatures:
        context.describe("Signature", "None")
        return
    context.not_covered(
        "Whether the signer's certificate is trusted, or was withdrawn, was not checked."
    )
    for signature in signatures:
        signer = _common_name(signature.get("subject", ""))
        context.describe("Signed by", signer or "Not named")
        for stamp in signature.get("countersignatures", []):
            if isinstance(moment := stamp.get("sign_time"), datetime):
                context.describe("Signed", _iso(moment))
        signed, actual = signature.get("digest"), signature.get("file_digest")
        if signed and actual and signed != actual:
            context.add(
                "broken_signature",
                "Changed after it was signed",
                Severity.MEDIUM,
                "The signature belongs to different content. Someone may have altered a genuine "
                "program, or copied its signature onto another one. Damage has the same effect.",
                [
                    context.here(f"Signed by: {signer or 'not named'}"),
                    context.here(f"Hash that was signed: {signed}"),
                    context.here(f"Hash of this program: {actual}"),
                ],
            )
        elif not signature.get("verified"):
            context.not_covered("A signature is present, but it could not be checked.")
        elif signature.get("subject") and signature["subject"] == signature.get("issuer"):
            context.add(
                "self_signed_program",
                "Signed with a certificate that only vouches for itself",
                Severity.LOW,
                "Anyone can make such a certificate under any name, so the name proves nothing. "
                "Developers use them for testing.",
                [context.here(f"Signed by: {signer or 'not named'}")],
            )


def _common_name(subject: str) -> str:
    """Take the name out of "/C=US/O=Example Ltd/CN=Example Ltd"."""
    for key in ("CN", "O"):
        if match := re.search(rf"/{key}=(.*?)(?=/[A-Za-z0-9.]+=|$)", subject):
            return match.group(1)
    return ""


# --- How it is built --------------------------------------------------------------------


def _sections(program: dict[str, Any], data: bytes, context: DocumentContext) -> None:
    sections = program.get("sections", [])[:MAX_SECTIONS]
    layout, packed, rewritable = [], [], []
    missing = 0
    for section in sections:
        name = _text(section["name"]) or "(no name)"
        start, size = section["raw_data_offset"], section["raw_data_size"]
        content = data[start : start + size]
        missing = max(missing, start + size - len(data) if size else 0)
        can_run = bool(section["characteristics"] & _CAN_RUN)
        measured = hidden.entropy(content)
        abilities = " and ".join(
            word
            for word, flag in (("run", _CAN_RUN), ("be rewritten", _CAN_WRITE))
            if section["characteristics"] & flag
        )
        layout.append(
            context.here(
                f"{name}: {size:,} bytes, entropy {measured:.1f}"
                + (f", can {abilities}" if abilities else ""),
                start if size else None,
            )
        )
        if can_run and measured >= PACKED_CODE_ENTROPY and len(content) >= MIN_CODE_BYTES:
            packed.append(
                context.here(f"Code in {name} has entropy {measured:.2f} out of 8", start)
            )
        if can_run and section["characteristics"] & _CAN_WRITE:
            rewritable.append(context.here(f"Section {name} can be rewritten and run", start))
        _judge_section_name(name, context)

    if layout:
        context.add(
            "program_layout",
            "How the program is built",
            Severity.INFO,
            "Windows programs are divided into sections. Code normally has an entropy of about 6. "
            "Compressed or encrypted content is close to 8.",
            layout,
        )
    if packed:
        context.add(*PACKED, packed)
    if rewritable:
        context.add(
            "rewrites_itself",
            "Program that can change its own code",
            Severity.LOW,
            "Packed programs need this to unpack themselves. Compilers normally keep code and "
            "changeable data apart.",
            rewritable,
        )
    if missing > 0:
        context.add(
            "incomplete_program",
            "Program with a part missing",
            Severity.LOW,
            "Its own table of contents describes more data than the file has. Usually this is an "
            "incomplete download, but some malware breaks its structure to confuse tools.",
            [context.here(f"{missing:,} bytes are missing at the end")],
        )


def _judge_section_name(name: str, context: DocumentContext) -> None:
    lowered = name.lower()
    if tool := _PROTECTORS.get(lowered):
        context.add(
            "protected_program",
            "Program locked against inspection",
            Severity.MEDIUM,
            "Protection tools scramble a program so that nobody can study it. Malware uses them, "
            "and so do games and paid software to prevent copying.",
            [context.here(f"Section {name} is left by {tool}")],
        )
    elif tool := _PACKERS.get(lowered):
        context.add(
            "packed_with_known_tool",
            "Program compressed with a packing tool",
            Severity.LOW,
            "Packing hides a program's real content from inspection until it runs. It is also "
            "used simply to make programs smaller.",
            [context.here(f"Section {name} is left by {tool}")],
        )


# --- What its functions allow -----------------------------------------------------------


def _functions(program: dict[str, Any], context: DocumentContext) -> None:
    imports = [
        *program.get("import_details", []),
        *program.get("delayed_import_details", []),
    ]
    if any(entry["library_name"].lower() == "mscoree.dll" for entry in imports):
        context.describe("Made with", "Microsoft .NET")
        context.not_covered(
            "This is a .NET program. It lists its functions in another way, so they are not shown."
        )
        return
    names = list(dict.fromkeys(_imported_names(imports)))
    abilities: dict[str, list[str]] = {}
    for name in names:
        # Most functions exist twice: with A for old text encodings and W for Unicode.
        group = _ABILITY_OF.get(name) or _ABILITY_OF.get(re.sub(r"[AW]$", "", name))
        if group:
            abilities.setdefault(group, []).append(name)
    if abilities:
        context.add(
            "program_functions",
            "What its Windows functions allow",
            Severity.INFO,
            "A program lists the Windows functions it may use. That shows what it could do, not "
            "what it does. Ordinary programs need many of these too.",
            [
                context.here(
                    f"{group}: {', '.join(found[:MAX_NAMED_FUNCTIONS])}"
                    + (
                        f" and {len(found) - MAX_NAMED_FUNCTIONS} more"
                        if len(found) > MAX_NAMED_FUNCTIONS
                        else ""
                    )
                )
                for group, found in abilities.items()
            ],
        )
    loads = any(name.startswith(("LoadLibrary", "LdrLoadDll")) for name in names)
    finds = any(name in ("GetProcAddress", "LdrGetProcedureAddress") for name in names)
    if loads and finds and len(names) <= FEW_FUNCTIONS:
        context.add(
            "hides_its_functions",
            "Program that hides which functions it uses",
            Severity.LOW,
            "It lists almost nothing except the two functions that fetch others while it runs. "
            "Packed programs do this, and it keeps inspection tools in the dark.",
            [context.here(f"All {len(names)} listed functions: {', '.join(names)}")],
        )


def _imported_names(imports: list[dict[str, Any]]) -> Iterator[str]:
    for entry in imports:
        for function in entry.get("functions", []):
            if name := function.get("name"):
                yield str(name)


def _text(value: object) -> str:
    text = value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)
    return text.strip("\x00 ")


def _iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")

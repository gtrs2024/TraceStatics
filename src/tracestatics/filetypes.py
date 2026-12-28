"""The file types TraceStatics recognises and the extensions each one normally uses."""

from dataclasses import dataclass

EXECUTABLE = "executable"
DOCUMENT = "document"
IMAGE = "image"
ARCHIVE = "archive"
MEDIA = "media"
SCRIPT = "script"
TEXT = "text"
OTHER = "other"

TEXT_CATEGORIES = frozenset({SCRIPT, TEXT})


@dataclass(frozen=True)
class FileType:
    type_id: str
    label: str
    category: str
    extensions: frozenset[str] = frozenset()
    # Report any extension that is not listed, even an unfamiliar one such as ".dat".
    strict_extension: bool = False


def _type(
    type_id: str, label: str, category: str, extensions: str = "", strict: bool = False
) -> FileType:
    names = frozenset(f".{name}" for name in extensions.split())
    return FileType(type_id, label, category, names, strict)


_PE_EXTENSIONS = (
    "exe dll sys scr com ocx cpl drv efi pif mui ax acm tsp pyd node winmd xll fon ime sfx rll"
)

FILE_TYPES: dict[str, FileType] = {
    file_type.type_id: file_type
    for file_type in (
        _type("pe_exe", "Windows program (PE)", EXECUTABLE, _PE_EXTENSIONS, strict=True),
        _type("pe_dll", "Windows library (PE DLL)", EXECUTABLE, _PE_EXTENSIONS, strict=True),
        _type("dos_exe", "DOS program (MZ)", EXECUTABLE, "exe com sys ovl", strict=True),
        _type("lnk", "Windows shortcut", EXECUTABLE, "lnk", strict=True),
        _type("elf", "Linux program (ELF)", EXECUTABLE, "elf so o run axf"),
        _type("macho", "macOS program (Mach-O)", EXECUTABLE, "dylib so o bundle node"),
        _type("java_class", "Java class file", EXECUTABLE, "class"),
        _type("pdf", "PDF document", DOCUMENT, "pdf ai"),
        _type("rtf", "Rich Text document", DOCUMENT, "rtf"),
        _type("doc", "Word 97-2003 document", DOCUMENT, "doc dot wbk"),
        _type("xls", "Excel 97-2003 workbook", DOCUMENT, "xls xlt xla xlm"),
        _type("ppt", "PowerPoint 97-2003 presentation", DOCUMENT, "ppt pot pps ppa"),
        _type("docx", "Word document", DOCUMENT, "docx"),
        _type("docm", "Word document with macros enabled", DOCUMENT, "docm"),
        _type("dotx", "Word template", DOCUMENT, "dotx"),
        _type("dotm", "Word template with macros enabled", DOCUMENT, "dotm"),
        _type("xlsx", "Excel workbook", DOCUMENT, "xlsx"),
        _type("xlsm", "Excel workbook with macros enabled", DOCUMENT, "xlsm"),
        _type("xltx", "Excel template", DOCUMENT, "xltx"),
        _type("xltm", "Excel template with macros enabled", DOCUMENT, "xltm"),
        _type("xlsb", "Excel binary workbook", DOCUMENT, "xlsb"),
        _type("xlam", "Excel add-in", DOCUMENT, "xlam"),
        _type("pptx", "PowerPoint presentation", DOCUMENT, "pptx"),
        _type("pptm", "PowerPoint presentation with macros enabled", DOCUMENT, "pptm"),
        _type("ppsx", "PowerPoint slide show", DOCUMENT, "ppsx"),
        _type("ppsm", "PowerPoint slide show with macros enabled", DOCUMENT, "ppsm"),
        _type("potx", "PowerPoint template", DOCUMENT, "potx"),
        _type("potm", "PowerPoint template with macros enabled", DOCUMENT, "potm"),
        _type(
            "ooxml_encrypted",
            "Password-protected Office document",
            DOCUMENT,
            "docx docm dotx dotm xlsx xlsm xltx xltm xlsb xlam pptx pptm ppsx ppsm potx potm",
        ),
        _type("odf", "OpenDocument file", DOCUMENT, "odt ott ods ots odp otp odg odf"),
        _type("outlook_msg", "Outlook message", DOCUMENT, "msg oft"),
        _type("ole", "OLE compound file", OTHER),
        _type("msi", "Windows installer", EXECUTABLE, "msi msp mst", strict=True),
        _type("jpeg", "JPEG image", IMAGE, "jpg jpeg jpe jfif"),
        _type("png", "PNG image", IMAGE, "png apng"),
        _type("gif", "GIF image", IMAGE, "gif"),
        _type("bmp", "BMP image", IMAGE, "bmp dib"),
        _type("tiff", "TIFF image", IMAGE, "tif tiff dng nef cr2 arw"),
        _type("webp", "WebP image", IMAGE, "webp"),
        _type("heif", "HEIF image", IMAGE, "heic heif hif"),
        _type("avif", "AVIF image", IMAGE, "avif"),
        _type("ico", "Icon", IMAGE, "ico"),
        _type(
            "zip",
            "ZIP archive",
            ARCHIVE,
            "zip epub xpi whl nupkg vsix kmz ipa aar war ear appx msix cbz 3mf usdz pages"
            " numbers key",
        ),
        _type("jar", "Java archive", ARCHIVE, "jar war ear"),
        _type("apk", "Android app", ARCHIVE, "apk"),
        _type("rar", "RAR archive", ARCHIVE, "rar cbr"),
        _type("7z", "7-Zip archive", ARCHIVE, "7z cb7"),
        _type("gzip", "Gzip archive", ARCHIVE, "gz tgz svgz"),
        _type("bzip2", "Bzip2 archive", ARCHIVE, "bz2 tbz2"),
        _type("xz", "XZ archive", ARCHIVE, "xz txz"),
        _type("tar", "TAR archive", ARCHIVE, "tar"),
        _type("cab", "Windows cabinet archive", ARCHIVE, "cab"),
        _type("iso", "Disc image (ISO 9660)", ARCHIVE, "iso"),
        _type("mp4", "MP4 or QuickTime media", MEDIA, "mp4 m4a m4v mov 3gp m4b"),
        _type("wav", "WAV audio", MEDIA, "wav"),
        _type("mp3", "MP3 audio", MEDIA, "mp3"),
        _type("font", "Font", MEDIA, "ttf otf ttc woff woff2"),
        _type("bplist", "Apple binary property list", OTHER, "plist strings"),
        _type("html", "HTML page", TEXT, "html htm xhtml hta"),
        # An SVG picture is text, and can hold script code like a web page.
        _type("svg", "SVG image", TEXT, "svg"),
        _type("xml", "XML document", TEXT, "xml svg xsl xslt plist rdf rss config"),
        _type("script", "Script", SCRIPT, "sh bash zsh py pl rb command tool"),
        _type("text", "Plain text", TEXT, "txt text log md csv tsv json ini cfg conf yaml yml"),
        _type("empty", "Empty file", OTHER),
        _type("unknown", "Unknown binary data", OTHER),
    )
}

# Text files of these kinds run when opened on Windows. Their language cannot be
# proven from the content, so the extension decides and the result says so.
SCRIPT_EXTENSIONS: dict[str, str] = {
    ".ps1": "PowerShell",
    ".bat": "Windows batch",
    ".cmd": "Windows batch",
    ".vbs": "VBScript",
    ".vbe": "encoded VBScript",
    ".js": "JavaScript",
    ".jse": "encoded JavaScript",
    ".wsf": "Windows Script File",
    ".hta": "HTML application",
}

# Extensions that make Windows run a file when it is double-clicked.
RUNNABLE_EXTENSIONS = frozenset(
    {".exe", ".scr", ".com", ".pif", ".cpl", ".msi", ".lnk", ".jar", *SCRIPT_EXTENSIONS}
)

# Extensions people trust, used as the decoy in names such as "invoice.pdf.exe".
DECOY_EXTENSIONS = frozenset(
    f".{name}"
    for name in "pdf doc docx xls xlsx ppt pptx rtf txt csv jpg jpeg png gif mp3 mp4 zip".split()
)


def types_claimed_by(extension: str) -> list[FileType]:
    """The types a file name implies, for example ".pdf" implies a PDF document."""
    if extension in SCRIPT_EXTENSIONS:
        return [FILE_TYPES["script"]]
    return [item for item in FILE_TYPES.values() if extension in item.extensions]

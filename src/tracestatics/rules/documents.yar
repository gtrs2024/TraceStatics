/*
    Script code found inside PDF files and Office documents.
*/

rule pdf_reader_exploit
{
    meta:
        title = "Script that calls PDF functions known for attacks"
        severity = "high"
        why = "These rarely used functions had serious flaws in older PDF readers, and exploits call them. Ordinary forms have almost no use for them."
    strings:
        $collect = /collab\s{0,4}\.\s{0,4}(collectemailinfo|geticon)\s{0,4}\(/ nocase
        $player = /media\s{0,4}\.\s{0,4}newplayer\s{0,4}\(/ nocase
        $dictionary = /spell\s{0,4}\.\s{0,4}customdictionaryopen\s{0,4}\(/ nocase
        $printf = /util\s{0,4}\.\s{0,4}printf\s{0,4}\(\s{0,4}["']%\d{4}/ nocase
    condition:
        any of them
}

rule pdf_opens_attachment
{
    meta:
        title = "Script that opens an attached file"
        severity = "high"
        why = "The script takes a file out of the PDF and opens it, so reading the PDF can be enough to start something else."
    strings:
        $export = /exportdataobject\s{0,4}\([^)]{0,200}nlaunch["']?\s{0,4}:\s{0,4}[12]/ nocase
    condition:
        $export
}

rule script_carries_machine_code
{
    meta:
        title = "Script that carries machine code"
        severity = "high"
        why = "Long runs of coded characters like these are how scripts smuggle machine code into memory. Some old language files contain similar text."
    strings:
        $unicode = /(%u[0-9a-f]{4}){20}/ nocase
        $hex = /(\\x[0-9a-f]{2}){60}/ nocase
    condition:
        any of them
}

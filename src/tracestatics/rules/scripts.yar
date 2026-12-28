/*
    Commands and scripts commonly used to fetch, hide or start malicious code.
    Every rule needs a title, a severity (info, low, medium or high) and a reason.
*/

rule powershell_download_and_run
{
    meta:
        title = "PowerShell command that downloads and runs code"
        severity = "high"
        why = "Fetching code and running it in one step leaves no file behind to inspect. It is one of the most common ways malware is delivered, though a few legitimate installers do the same."
    strings:
        $run_fetched = /(iex|invoke-expression)\s{0,4}[\(&"'$][^\r\n]{0,160}(downloadstring|downloaddata|invoke-webrequest|invoke-restmethod|iwr |irm )/ nocase ascii wide
        $fetch_piped = /(downloadstring|downloaddata|invoke-webrequest|invoke-restmethod|iwr |irm )[^\r\n]{0,300}\|\s{0,4}(iex|invoke-expression)/ nocase ascii wide
        $save_started = /(downloadfile|start-bitstransfer|invoke-webrequest|iwr )[^\r\n]{0,400}(start-process|invoke-item|shellexecute)/ nocase ascii wide
    condition:
        any of them
}

rule powershell_encoded_command
{
    meta:
        title = "PowerShell command hidden by encoding"
        severity = "medium"
        why = "PowerShell can run commands written as Base64, which hides them from a reader. Some administration tools use this to avoid quoting problems."
    strings:
        $encoded = /powershell(\.exe)?["']?\s[^\r\n]{0,200}[\-\/]e(c|nc|ncodedcommand)?\s{1,4}["']?[a-z0-9+\/]{40}/ nocase ascii wide
    condition:
        $encoded
}

rule powershell_hidden_window
{
    meta:
        title = "PowerShell started in a hidden window"
        severity = "medium"
        why = "Hiding the window stops the user from noticing that something is running. Scheduled maintenance scripts sometimes do this too."
    strings:
        $hidden = /powershell(\.exe)?["']?\s[^\r\n]{0,200}[\-\/]w(in[a-z]{0,9})?\s{1,4}["']?hidden/ nocase ascii wide
    condition:
        $hidden
}

rule windows_tool_misuse
{
    meta:
        title = "Built-in Windows tool used to fetch or decode code"
        severity = "high"
        why = "These commands make trusted Windows programs download, decode or run code. Attackers use them because security software trusts the programs."
    strings:
        $certutil = /certutil(\.exe)?["']?\s[^\r\n]{0,120}[\-\/](urlcache|decode)/ nocase ascii wide
        $bitsadmin = /bitsadmin(\.exe)?["']?\s[^\r\n]{0,120}\/transfer/ nocase ascii wide
        $mshta = /mshta(\.exe)?["']?\s{1,4}["']?(https?:|javascript:|vbscript:)/ nocase ascii wide
        $regsvr32 = /regsvr32(\.exe)?["']?\s[^\r\n]{0,120}\/i:https?:/ nocase ascii wide
        $rundll32 = /rundll32(\.exe)?["']?\s{1,4}["']?javascript:/ nocase ascii wide
    condition:
        any of them
}

rule script_downloads_and_runs
{
    meta:
        title = "Script that downloads, saves and runs a file"
        severity = "high"
        why = "The script contains the three parts of a typical downloader: a web request, a way to save the result, and a way to run it."
    strings:
        $fetch1 = "MSXML2.XMLHTTP" nocase ascii wide
        $fetch2 = "MSXML2.ServerXMLHTTP" nocase ascii wide
        $fetch3 = "Microsoft.XMLHTTP" nocase ascii wide
        $fetch4 = "WinHttp.WinHttpRequest" nocase ascii wide
        $save1 = "ADODB.Stream" nocase ascii wide
        $save2 = "SaveToFile" nocase ascii wide
        $run1 = "WScript.Shell" nocase ascii wide
        $run2 = "Shell.Application" nocase ascii wide
    condition:
        any of ($fetch*) and any of ($save*) and any of ($run*)
}

rule script_starts_programs
{
    meta:
        title = "Script that starts other programs"
        severity = "medium"
        why = "Windows scripts sent by email or found inside documents rarely need to start programs. Administration scripts often do."
    strings:
        $shell = "WScript.Shell" nocase ascii wide
        $run = /\.(run|exec)\s{0,4}[\(\s"']/ nocase ascii wide
    condition:
        $shell and $run
}

rule script_hides_its_code
{
    meta:
        title = "Script that decodes and runs hidden code"
        severity = "medium"
        why = "The real code is stored in disguise and only appears when the script runs, which defeats a quick reading. Some websites do this to protect or shrink their code."
    strings:
        $eval_decoded = /(eval|execute|executeglobal|new function)\s{0,4}\(\s{0,4}(unescape|atob|string\.fromcharcode|decodeuricomponent)\s{0,4}\(/ nocase ascii wide
        $long_char_list = /fromcharcode\s{0,4}\(\s{0,4}(\d{1,3}\s{0,2},\s{0,2}){20}/ nocase ascii wide
        $chr_chain = /(chrw?\$?\(\s{0,2}\d{1,3}\s{0,2}\)\s{0,2}[&+]\s{0,2}){10}/ nocase ascii wide
    condition:
        any of them
}

rule python_runs_hidden_code
{
    meta:
        title = "Python that unpacks and runs hidden code"
        severity = "medium"
        why = "The real code is stored in disguise and only appears when the script runs. A few honest installers pack themselves this way."
    strings:
        $run_decoded = /\b(exec|eval)\s{0,4}\([^\r\n]{0,80}(b64decode|b32decode|decompress|unhexlify|marshal\.loads)\s{0,4}\(/ ascii wide
    condition:
        $run_decoded
}

rule web_shell
{
    meta:
        title = "Web page that runs any command it is sent"
        severity = "high"
        why = "Whoever knows the address can control the web server. Attackers leave such a page behind to come back. Honest pages do not run text from a visitor as code."
    strings:
        $php = /\b(eval|assert|system|exec|shell_exec|passthru|popen|proc_open)\s{0,4}\(\s{0,4}@?\$_(get|post|request|cookie)\s{0,4}\[/ nocase ascii wide
    condition:
        $php
}

rule asks_for_password
{
    meta:
        title = "Script that asks for a password in its own window"
        severity = "medium"
        why = "The window looks like a system message, but the script receives the password. Some installers do this for convenience."
    strings:
        $dialog = /display dialog[^\r\n]{0,400}hidden answer/ nocase ascii wide
    condition:
        $dialog
}

rule password_sent_to_bare_address
{
    meta:
        title = "Page that sends a password to a bare IP address"
        severity = "medium"
        why = "Websites have names. A sign-in page that sends the password to a number is typical of phishing. The settings pages of routers and test servers do this too."
    strings:
        $form = /<form[^>]{0,300}action\s{0,4}=\s{0,4}["']?https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/ nocase ascii wide
        $password = /type\s{0,4}=\s{0,4}["']?password/ nocase ascii wide
    condition:
        all of them
}

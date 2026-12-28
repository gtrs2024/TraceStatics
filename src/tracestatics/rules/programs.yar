/*
    Windows programs, and the standard antivirus test file.
*/

rule process_injection
{
    meta:
        title = "Functions used to put code into another program"
        severity = "medium"
        why = "Together these functions let a program run its code inside another one, which hides it. Debuggers and security products use them too."
    strings:
        $allocate = "VirtualAllocEx" ascii wide
        $write = "WriteProcessMemory" ascii wide
        $start1 = "CreateRemoteThread" ascii wide
        $start2 = "NtCreateThreadEx" ascii wide
        $start3 = "QueueUserAPC" ascii wide
        $start4 = "SetThreadContext" ascii wide
    condition:
        uint16(0) == 0x5A4D and $allocate and $write and any of ($start*)
}

rule upx_packed
{
    meta:
        title = "Program compressed with UPX"
        severity = "low"
        why = "Packing hides a program's real content from inspection until it runs. UPX is also used simply to make programs smaller."
    strings:
        $section0 = "UPX0" ascii
        $section1 = "UPX1" ascii
    condition:
        uint16(0) == 0x5A4D and $section0 in (0..4096) and $section1 in (0..4096)
}

rule eicar_test_file
{
    meta:
        title = "EICAR antivirus test file"
        severity = "high"
        why = "This is the harmless file that the security industry uses to check that detection works. It is not malware, but any scanner should report it."
    strings:
        // Written as bytes so that antivirus software does not report this rule file.
        $eicar = { 24 45 49 43 41 52 2D 53 54 41 4E 44 41 52 44 2D 41 4E 54 49 56 49 52 55 53 2D 54 45 53 54 2D 46 49 4C 45 21 24 48 2B 48 2A }
    condition:
        $eicar
}

rule process_hollowing
{
    meta:
        title = "Functions used to replace a running program with another"
        severity = "high"
        why = "The program can start something harmless, empty it, and put other code in its place. Ordinary software has almost no reason to do this."
    strings:
        $empty1 = "NtUnmapViewOfSection" ascii wide
        $empty2 = "ZwUnmapViewOfSection" ascii wide
        $write = "WriteProcessMemory" ascii wide
        $point1 = "SetThreadContext" ascii wide
        $resume = "ResumeThread" ascii wide
    condition:
        uint16(0) == 0x5A4D and any of ($empty*) and $write and $point1 and $resume
}

rule downloads_and_starts_files
{
    meta:
        title = "Program that can download a file and start it"
        severity = "medium"
        why = "Small programs that only fetch and start another one are a common first step of an attack. Updaters and installers do the same."
    strings:
        $download1 = "URLDownloadToFile" ascii wide
        $download2 = "URLDownloadToCacheFile" ascii wide
        $start1 = "ShellExecute" ascii wide
        $start2 = "CreateProcess" ascii wide
        $start3 = "WinExec" ascii wide
    condition:
        uint16(0) == 0x5A4D and any of ($download*) and any of ($start*)
}

rule reads_saved_passwords
{
    meta:
        title = "Program that can read passwords saved in a browser"
        severity = "medium"
        why = "It names the file in which browsers keep passwords, and the function that unlocks it. Browsers do this themselves when they import from one another."
    strings:
        $file = "Login Data" ascii wide
        $folder = "\\User Data" ascii wide
        $unlock = "CryptUnprotectData" ascii wide
    condition:
        uint16(0) == 0x5A4D and all of them
}

rule looks_for_analysis_tools
{
    meta:
        title = "Program that checks whether it is being examined"
        severity = "medium"
        why = "It looks for signs of a virtual machine or a sandbox, where suspicious files are tested, and can then behave. Some games and paid software check as well."
    strings:
        $sign1 = "SbieDll.dll" nocase ascii wide
        $sign2 = "VBoxGuest" nocase ascii wide
        $sign3 = "VBoxService" nocase ascii wide
        $sign4 = "vmtoolsd" nocase ascii wide
        $sign5 = "vmwaretray" nocase ascii wide
        $sign6 = "wine_get_unix_file_name" ascii wide
        $sign7 = "cuckoomon" nocase ascii wide
        $sign8 = "qemu-ga" nocase ascii wide
    condition:
        uint16(0) == 0x5A4D and 3 of them
}

rule records_keyboard
{
    meta:
        title = "Program that can record the keyboard and use the internet"
        severity = "medium"
        why = "It can read keys pressed in other programs, and send data out. Games and shortcut tools need the same functions."
    strings:
        $keys1 = "SetWindowsHookEx" ascii wide
        $keys2 = "GetAsyncKeyState" ascii wide
        $keys3 = "GetKeyboardState" ascii wide
        $keys4 = "GetRawInputData" ascii wide
        $network1 = "InternetOpen" ascii wide
        $network2 = "HttpSendRequest" ascii wide
        $network3 = "WinHttpOpen" ascii wide
        $network4 = "WS2_32.dll" nocase ascii wide
    condition:
        // Large programs use a bit of everything.
        uint16(0) == 0x5A4D and filesize < 2MB and 2 of ($keys*) and any of ($network*)
}

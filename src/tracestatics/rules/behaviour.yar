/*
    Signs of what a file is meant to do once it runs.
*/

rule deletes_backups
{
    meta:
        title = "Command that deletes Windows backups"
        severity = "high"
        why = "Ransomware deletes restore points so that files cannot be recovered. Ordinary software has almost no reason to."
    strings:
        $vssadmin = /vssadmin(\.exe)?["']?\s{1,4}delete\s{1,4}shadows/ nocase ascii wide
        $wmic = /wmic(\.exe)?["']?\s{1,4}shadowcopy\s{1,4}delete/ nocase ascii wide
        $wbadmin = /wbadmin(\.exe)?["']?\s{1,4}delete\s{1,4}(catalog|systemstatebackup)/ nocase ascii wide
        $bcdedit = /bcdedit(\.exe)?["']?\s[^\r\n]{0,80}recoveryenabled\s{1,4}no/ nocase ascii wide
    condition:
        any of them
}

rule disables_protection
{
    meta:
        title = "Attempt to switch off Windows security"
        severity = "high"
        why = "These commands turn off or bypass Microsoft Defender or script scanning. Malware does this first so that the rest goes unnoticed."
    strings:
        $defender_off = /set-mppreference\s[^\r\n]{0,120}-disable[a-z]{4,40}\s{1,4}(\$true|1)/ nocase ascii wide
        $exclusion = /add-mppreference\s[^\r\n]{0,120}-exclusion(path|process|extension)/ nocase ascii wide
        $amsi = "amsiInitFailed" nocase ascii wide
    condition:
        any of them
}

rule ransom_note
{
    meta:
        title = "Text that reads like a ransom note"
        severity = "high"
        why = "The text says files were encrypted or locked and mentions payment or decryption. News articles and training material can also match."
    strings:
        $claim = /your\s{1,3}([a-z]{1,12}\s{1,3}){0,3}(files|documents|data|network)[^\r\n]{0,60}(have been|has been|were|are)\s{1,3}(encrypted|locked)/ nocase ascii wide
        $payment1 = "bitcoin" nocase ascii wide
        $payment2 = "monero" nocase ascii wide
        $payment3 = "tor browser" nocase ascii wide
        $payment4 = "decryption key" nocase ascii wide
        $payment5 = "decryptor" nocase ascii wide
        $payment6 = "ransom" nocase ascii wide
    condition:
        // A note says it all in one place. A large program can hold both by coincidence.
        for any i in (1..#claim) : (
            any of ($payment*) in (@claim[i] - 4000 .. @claim[i] + 8000)
        )
}

rule steals_passwords
{
    meta:
        title = "Signs of a password-stealing tool"
        severity = "high"
        why = "These names belong to tools that copy passwords out of Windows memory. Security testers use the same tools."
    strings:
        $command1 = "sekurlsa::logonpasswords" nocase ascii wide
        $command2 = "lsadump::sam" nocase ascii wide
        $dump = "MiniDumpWriteDump" ascii wide
        $target = "lsass.exe" nocase ascii wide
        $command3 = /comsvcs(\.dll)?["']?\s{0,4},?\s{0,4}["']?(minidump|#\+?24)/ nocase ascii wide
    condition:
        any of ($command*) or ($dump and $target)
}

rule starts_with_windows
{
    meta:
        title = "Refers to starting automatically with Windows"
        severity = "low"
        why = "Malware registers itself to start again after a reboot. Very many ordinary programs do the same."
    strings:
        $run_key = /software\\{1,2}microsoft\\{1,2}windows\\{1,2}currentversion\\{1,2}run/ nocase ascii wide
        $task = /schtasks(\.exe)?["']?\s[^\r\n]{0,40}\/create/ nocase ascii wide
    condition:
        any of them
}

rule restarts_from_user_folder
{
    meta:
        title = "Sets a program in a user folder to start by itself"
        severity = "medium"
        why = "Malware saves itself where no administrator rights are needed and makes Windows start it again. Some chat and update programs are installed this way too."
    strings:
        $run_key = /currentversion\\{1,2}run[^\r\n]{0,200}(%(local)?appdata%|%temp%|%public%|\$env:(local)?(appdata|temp|public)|\\appdata\\|\\temp\\)/ nocase ascii wide
        $task = /schtasks(\.exe)?["']?\s[^\r\n]{0,40}\/create[^\r\n]{0,300}(%(local)?appdata%|%temp%|%public%|\$env:(local)?(appdata|temp|public)|\\appdata\\|\\temp\\)/ nocase ascii wide
    condition:
        any of them
}

rule remote_control_shell
{
    meta:
        title = "Hands the command line to another computer"
        severity = "high"
        why = "It connects a command line to a network address, so someone else can type commands. Training material and security tools contain the same line."
    strings:
        $bash = /(ba|z|k)?sh\s{1,4}-i[^\r\n]{0,60}\/dev\/(tcp|udp)\// ascii wide
        $descriptor = /exec\s{1,4}\d{1,3}<>\s{0,4}\/dev\/(tcp|udp)\// ascii wide
        $netcat = /\bnc(at)?(\.exe)?\s[^\r\n]{0,120}-e\s{1,4}["']?(\/bin\/(ba)?sh|cmd|powershell)/ nocase ascii wide
    condition:
        any of them
}

rule sends_data_to_chat_service
{
    meta:
        title = "Contains an address for posting to a chat service"
        severity = "medium"
        why = "Stolen data is often sent to a private Telegram or Discord channel, because that traffic looks ordinary. Honest chat bots and alert scripts use the same addresses."
    strings:
        $telegram = "api.telegram.org/bot" nocase ascii wide
        $discord = /discord(app)?\.com\/api\/webhooks\// nocase ascii wide
    condition:
        any of them
}

rule mines_cryptocurrency
{
    meta:
        title = "Signs of a cryptocurrency miner"
        severity = "medium"
        why = "These names belong to programs that use a computer's power to earn digital money. People install them on purpose too, so ask whether the owner knew."
    strings:
        $pool = /stratum\+(tcp|ssl|tls):\/\// nocase ascii wide
        // As a whole word. Five letters alone turn up by chance in encoded data.
        $tool = "xmrig" nocase ascii wide fullword
        $option = "--donate-level" nocase ascii wide
    condition:
        any of them
}

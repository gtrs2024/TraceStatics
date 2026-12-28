# What it detects

Every finding comes with a reason, the evidence and its exact place. The ratings are explained in the
[user guide](user-guide.md#read-a-result).

## Disguises

| Sign | Rating |
|---|---|
| Program disguised as another kind of file, such as `invoice.pdf.exe` | High |
| Program with an unusual extension | Medium |
| Macro document named as an ordinary one | Medium |
| Web page or script named as another kind of file | Medium |
| Name does not match the content | Low |
| Program named like a part of Windows, but not from Microsoft | Medium |
| Windows tool under another name | Medium |

## Hidden data

| Sign | Rating |
|---|---|
| Program hidden after the end of a file, or as encoded text | High |
| Attached file that Windows would run | High |
| Archive hidden after the end of a file | Medium |
| Encoded text in the form that PowerShell runs | Medium |
| Entry that expands to an extreme size | Medium |
| Unknown data that looks encrypted | Low |

## Office documents

| Sign | Rating |
|---|---|
| Macro that runs by itself and starts programs or downloads files | High |
| Macro that can run raw machine code | High |
| Macros whose source code cannot be read | High |
| Old-style Excel macro that runs by itself | High |
| Template or object loaded from another computer | High |
| Field that starts another program | High |
| Macro that runs by itself, or can start programs or download data | Medium |
| Connection to a network share when opened | Medium |
| Old Equation Editor | Medium |
| Sheet that Excel's menus do not show | Low |

## PDF documents

| Sign | Rating |
|---|---|
| Tries to start a program | High |
| Disguised command name | High |
| JavaScript that runs by itself | Medium |
| Opens a link or file by itself | Medium |
| File hidden in the PDF's data | Medium |
| Form that sends what is typed to a website | Low |

## Windows programs

| Sign | Rating |
|---|---|
| Changed after it was signed | Medium |
| Locked against inspection | Medium |
| Hides which functions it uses, or can change its own code | Low |
| Compressed with a packing tool | Low |
| What its functions allow, such as using the internet or starting programs | Information |

## Images

| Sign | Rating |
|---|---|
| Web code hidden in a picture | High |
| Picture that can run script code | Medium |
| Place, camera, editing software | Information |

## Links

| Sign | Rating |
|---|---|
| Link that hides where it goes, such as `hxxp://www.mybank.com@example.com` | Medium |
| Link that downloads a program or script | Medium |
| Link to a bare IP address, or to a hidden Tor site | Medium |
| Shortened link, or a name with special characters | Low |

## YARA rules

YARA rules describe patterns in the content of a file. These 31 come with TraceStatics, and you can
[add your own](user-guide.md#add-your-own-yara-rules).

| Rule | Rating | Name |
|---|---|---|
| Command that deletes Windows backups | High | `deletes_backups` |
| Attempt to switch off Windows security | High | `disables_protection` |
| Text that reads like a ransom note | High | `ransom_note` |
| Signs of a password-stealing tool | High | `steals_passwords` |
| Hands the command line to another computer | High | `remote_control_shell` |
| Script that calls PDF functions known for attacks | High | `pdf_reader_exploit` |
| Script that opens an attached file | High | `pdf_opens_attachment` |
| Script that carries machine code | High | `script_carries_machine_code` |
| EICAR antivirus test file | High | `eicar_test_file` |
| Functions used to replace a running program with another | High | `process_hollowing` |
| PowerShell command that downloads and runs code | High | `powershell_download_and_run` |
| Built-in Windows tool used to fetch or decode code | High | `windows_tool_misuse` |
| Script that downloads, saves and runs a file | High | `script_downloads_and_runs` |
| Web page that runs any command it is sent | High | `web_shell` |
| Sets a program in a user folder to start by itself | Medium | `restarts_from_user_folder` |
| Contains an address for posting to a chat service | Medium | `sends_data_to_chat_service` |
| Signs of a cryptocurrency miner | Medium | `mines_cryptocurrency` |
| Functions used to put code into another program | Medium | `process_injection` |
| Program that can download a file and start it | Medium | `downloads_and_starts_files` |
| Program that can read passwords saved in a browser | Medium | `reads_saved_passwords` |
| Program that checks whether it is being examined | Medium | `looks_for_analysis_tools` |
| Program that can record the keyboard and use the internet | Medium | `records_keyboard` |
| PowerShell command hidden by encoding | Medium | `powershell_encoded_command` |
| PowerShell started in a hidden window | Medium | `powershell_hidden_window` |
| Script that starts other programs | Medium | `script_starts_programs` |
| Script that decodes and runs hidden code | Medium | `script_hides_its_code` |
| Python that unpacks and runs hidden code | Medium | `python_runs_hidden_code` |
| Script that asks for a password in its own window | Medium | `asks_for_password` |
| Page that sends a password to a bare IP address | Medium | `password_sent_to_bare_address` |
| Refers to starting automatically with Windows | Low | `starts_with_windows` |
| Program compressed with UPX | Low | `upx_packed` |

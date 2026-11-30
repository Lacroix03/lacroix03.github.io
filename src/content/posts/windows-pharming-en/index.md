---
title: "Windows Pharming Malware Analysis"
published: 2024-11-17
tags: ["Malware Analysis", "Pharming", "Windows", "PECompact"]
category: "Malware Analysis"
lang: "en"
urlSlug: "windows-pharming"
translationKey: "windows-pharming"
---

## Overview

This Windows pharming sample uses a single value retrieved from an external page to change address mappings for 70 domains, including Korean banks and web portals. The code shows the full sequence: an HTTP request, extraction of a value from the response, and writes to `hosts` and `hosts.ics` that pair that value with each domain. The sample can also download another executable when the user opens a particular page. Without the responses served at the time, I could not establish where bank connections actually went or which additional file was distributed.

## Static analysis

Exeinfo PE identifies the original executable as `PEcompact v.3.02.2`. The file is `0x6800` bytes (26,624 bytes) on disk, and its entry point RVA is `0x1000`.

I covered the unpacking procedure in my [earlier PECompact analysis](/en/posts/pecompact-3-0-2-manual-unpacking/).

![image.png](/posts/windows-pharming/image.png)

The PE timestamp reads April 18, 2014 (UTC).

![image.png](/posts/windows-pharming/image-1.png)

## Behavioral analysis

### File size check and duplicate execution control

Early in execution, the sample calls `0x4011C7`, which opens its own executable, divides the file size by 1,024, and compares the integer quotient with 28. The dumped file’s size satisfies the condition for a branch that attempts to halt the system. In that branch, the sample requests activation of `SeShutdownPrivilege` and calls `NtRaiseHardError`.

The sample creates a mutex named `otwycgcgkoswaeimquycgk49`.

![image.png](/posts/windows-pharming/image-2.png)

At `0x40160A`, the sample obtains its own PID with `GetCurrentProcessId` and passes it to `OpenProcess`. The access mask `0x1F0FFF` requests full process access (`PROCESS_ALL_ACCESS` in this sample).

![image.png](/posts/windows-pharming/image-3.png)

Next, `LookupPrivilegeValueA` retrieves the locally unique identifier (LUID) for `SeDebugPrivilege`. The subsequent token privilege request uses this identifier.

![image.png](/posts/windows-pharming/image-4.png)

The arguments to `AdjustTokenPrivileges` include the target token handle and the requested privilege state. Windows can enable the privilege only if the token already holds it. The screenshot shows the request; its outcome is unknown.

![image.png](/posts/windows-pharming/image-5.png)

### 3. Self-copying and autostart registration

The installation function at `0x401966` builds a destination path under `%CommonProgramFiles%`, preserving the executable’s filename. It attempts to copy the file if the current and destination paths differ. The same function writes the executable’s filename as text to `C:\koreaautoup.bmp`. In the analysis environment, I found `%LOCALAPPDATA%\VirtualStore\koreaautoup.bmp`. Opening it in Notepad revealed the filename I had used for the sample: a 64-character hash followed by `.exe`.

![image.png](/posts/windows-pharming/image-6.png)

In the decompiled code, the first argument to `SafeFileCopy`, labeled `TrimmedModuleFilePath`, is the source path. The variable `v24` holds the installation path. The following line passes the source path to `Delete_file`.

![image.png](/posts/windows-pharming/image-7.png)

### 4. Using a Qzone response to remap Korean bank and portal domains

The routine at `0x4026D8` appends `hxxp://kt[.]tobeuapk[.]com/lude.html` to the Internet Explorer executable path and attempts to launch the browser in a hidden window. The malware itself reads its configuration value from `hxxp://user[.]qzone[.]qq[.]com/1055869208`.

The sample decodes the Qzone URL and passes it to `sub_40287F`. A lower-level routine extracts the text between the first two `#` characters in the HTTP response. The return value is stored in `v1`.

The code releases the previous global value, assigns `v1` to `dword_41036E`, and calls `sub_405CB6`. The green annotation in the screenshot shows only part of the account number. The full number recovered from the dump is `1055869208`.

![image.png](/posts/windows-pharming/image-8.png)

The routine `sub_405CB6` iterates over 70 domains at `0x40F714`. It builds each line from the extracted value, a space, and the domain name. The list includes `www.wooribank.com`, `banking.shinhan.com`, and `www.naver.com`, as well as spelling variants such as `www.woridank.com`.

![image.png](/posts/windows-pharming/image-9.png)

### 5. Monitoring Internet Explorer and downloading an additional file

The sample registers a timer with an interval of roughly six minutes and enters a message loop. In the screenshot, `GetMessageA(v39, 0, 0, 0)` waits for a message for the current thread and stores it in the `MSG` structure pointed to by `v39`. The timer callbacks perform the checks. The six-minute callback calls the Qzone lookup function at `0x4027EE` again.

![image.png](/posts/windows-pharming/image-10.png)

The one-second callback invokes `sub_40647E`, which looks for a process named `AYAgent.aye`, an ESTsoft antivirus process. If the lookup returns a PID, the routine looks for a visible window belonging to that process and attempts to hide it.

The call to `DnsFlushResolverCache` sits outside that conditional block. It therefore runs even when the process lookup fails. Read alongside the earlier writes to `hosts`, this suggests that the sample attempts to clear cached name-resolution results after changing the mappings.

![image.png](/posts/windows-pharming/image-11.png)

## Indicators of compromise

| Type | Value | Significance and evidence |
| --- | --- | --- |
| Original SHA-256 | `8d5517a92aa61091a4066a8e718329900ade059536162d0aa3b397188aa55c9f` | Identifies the PECompact-packed sample in the original analysis and in a public execution report for the same hash. |
| Mutex | `otwycgcgkoswaeimquycgk49` | The name in the disassembly matches the call argument observed in the debugger. |
| Filename marker | `C:\koreaautoup.bmp` · `%LOCALAPPDATA%\VirtualStore\koreaautoup.bmp` | The code writes to the first path. The file was found at the second path in the original analysis environment. |
| Installation path | `%CommonProgramFiles%\<executable filename>` | The sample copies itself to this directory and retains its executable filename. |
| Autostart registry value | `koreaautoup` under `HKLM\Software\Microsoft\Windows\CurrentVersion\Run` | Stores the full path to the copied executable. |

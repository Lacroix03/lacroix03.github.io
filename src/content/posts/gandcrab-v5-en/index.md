---
title: "GandCrab v5.0 Ransomware Analysis"
published: 2024-12-08
updated: 2026-11-30
lang: en
category: Malware Analysis
tags: [GandCrab, Ransomware]
urlSlug: gandcrab-v5
translationKey: gandcrab-v5
---

## GandCrab 5.0

Running the sample changed the lab machine’s wallpaper to display `ENCRYPTED BY GANDCRAB 5.0` and the name of the ransom note, `HLJYH-DECRYPT.html`. GandCrab operated globally as ransomware-as-a-service (RaaS) from early 2018 to mid-2019.

![The lab desktop after GandCrab changed the wallpaper](/assets/images/malware-analysis/gandcrab/64.png)

## Static analysis

Detect It Easy identified the sample as a PE32 executable for the i386 architecture. Its compiler signature matched Microsoft Visual C/C++ 18.00.21005 from Visual Studio 2013.

![File format, architecture and compiler signature in Detect It Easy](/assets/images/malware-analysis/gandcrab/detect-it-easy.png)

The PE header’s `TimeDateStamp` field reads September 24, 2018 at 07:47:02 UTC.

![The timestamp and machine type in the PE file header](/assets/images/malware-analysis/gandcrab/01.png)

## Behavioral analysis

### Checking for another instance and inspecting the keyboard layout

GandCrab calls `OpenMutexW` to check whether another instance has already created the mutex `Global\XlAKFoxSKGOfSGOoSFOOFNOLPE`.

![The fixed global mutex name passed to OpenMutexW](/assets/images/malware-analysis/gandcrab/06.png)

It then reads the value named `1` under `HKCU\Keyboard Layout\Preload`. On the lab machine, the value was `00000412`, the identifier for the Korean keyboard layout.

![The Korean layout identifier registered under Keyboard Layout Preload](/assets/images/malware-analysis/gandcrab/07.png)

The debugger shows `lstrcmpiW` comparing that value with `00000419`, the Russian keyboard layout identifier. GandCrab uses this check to screen targets and exits before encryption when it detects the Russian layout.

![The Russian and Korean layout identifiers passed to lstrcmpiW](/assets/images/malware-analysis/gandcrab/11.png)

### The kill switch and machine-specific .lock names

Alongside the fixed mutex, the sample creates a mutex whose name varies by machine. In the debugger, `GetVolumeInformationW` queries `C:\`. The subsequent formatting code uses a value derived from the volume and a format string containing `ahnlab`.

![The volume information query for the C drive](/assets/images/malware-analysis/gandcrab/15.png)

![The volume-derived value and format string used by wsprintfW](/assets/images/malware-analysis/gandcrab/14.png)

In this run, the name passed to `CreateMutexW` was `Global\8A5BADBEE36955079582.lock`. A separate call to `CreateFileW` referenced `C:\c6d77140c6d776a770.lock`. The first name identifies a kernel object. The second identifies a file on disk.

![The machine-specific global mutex name](/assets/images/malware-analysis/gandcrab/17.png)

![The separate lock file path passed to CreateFileW](/assets/images/malware-analysis/gandcrab/54.png)

A kill switch can stop encryption when the ransomware finds a particular file or mutex already present. AhnLab demonstrated this behavior in GandCrab 4.x. The screenshots above show which names the 5.0 sample used in the lab. [AhnLab ASEC’s kill switch analysis](https://asec.ahnlab.com/en/16622/)

### Terminating processes and collecting host information

The sample starts enumerating processes with `Process32FirstW`, then calls `Process32NextW` to advance through the list. It compares process names against a list of targets.

![The process enumeration loop](/assets/images/malware-analysis/gandcrab/05.png)

![Program names used in the target comparison](/assets/images/malware-analysis/gandcrab/04.png)

Once it obtains a handle to a target process, it passes that handle to `TerminateProcess` and closes it with `CloseHandle`.

![The handle passed from OpenProcess to TerminateProcess and CloseHandle](/assets/images/malware-analysis/gandcrab/03.png)

GandCrab also gathers the account name, computer name, workgroup, language, operating system and security software.

![Host information fields and their values on the lab machine](/assets/images/malware-analysis/gandcrab/23.png)

The debugger shows `WORKGROUP` in `pc_group`, `ko-KR` in `pc_lang` and `x64` in `os_bit`. The security software field, `av`, contains `MsMpEng.exe`.

![The separator between pc_user and pc_name in memory](/assets/images/malware-analysis/gandcrab/29.png)

The sample joins these fields and values in a heap buffer, forming a string such as `pc_user=…&pc_name=…`.

### The random extension and registry values

GandCrab uses a random five-letter extension that can vary between runs. In the registry editor, the `ext` value contains a zero byte after the period and after each letter. Reading the bytes as UTF-16LE gives `.hljyh`, the same letters that appear on the wallpaper.

![The extension stored as binary data in the ext registry value](/assets/images/malware-analysis/gandcrab/46.png)

The sample generates an RSA key pair and stores key data under `HKCU\Software\keys_data\data`. A call to `CryptGenKey` is followed by `CryptExportKey`. The blob type values `6` and `7` designate public and private key blobs, respectively.

![RSA key generation and export calls](/assets/images/malware-analysis/gandcrab/45.png)

![The RSA1 marker and key length in the public registry value](/assets/images/malware-analysis/gandcrab/44.png)

### Traversing and encrypting files

GandCrab encrypts file contents with Salsa20/20, using a 32-byte key and an 8-byte nonce for each file. Salsa20/20 is a symmetric stream cipher whose internal transformation runs for 20 rounds.

When `ReadFile` succeeds and `NumberOfBytesRead` is greater than zero, the sample passes the input buffer and the actual byte count to `sub_40725A`. The routine performs ten double rounds to produce each 64-byte block of keystream. It XORs the keystream with the input data and places the result in an output buffer.

![The file processing loop and the separate 0x21C-byte write that follows it](/assets/images/malware-analysis/gandcrab/55.png)

After the read, the file pointer is at the end of the input region. The sample calls `SetFilePointerEx` to move it back by the number of bytes just read, then calls `WriteFile` on the same handle. The write replaces that region with an equal length of ciphertext. If the first write fails, the retry path shown in the debugger waits 100 milliseconds before another attempt.

During file selection, the code compares file and directory names. A separate debugger view showed a path already assembled with the new extension. That observation establishes the intended name, but does not establish whether the rename succeeded.

![File names checked during target selection](/assets/images/malware-analysis/gandcrab/51.png)

### The encoded host list and the observed HTTP request

Applying XOR with `0x05` to each byte of an embedded buffer reveals a semicolon-delimited list of host names.

![The loop that decodes the host list](/assets/images/malware-analysis/gandcrab/36.png)

![Host names separated by semicolons in the decoded buffer](/assets/images/malware-analysis/gandcrab/38.png)

The sample assembles the request path from several groups of strings. The first directory can be a name such as `includes` or `wp-content`. The next resembles an image directory, such as `imgs` or `images`. Short fragments form the file name, followed by an extension such as `gif` or `jpg`.

![Two-letter fragments used to assemble the file name](/assets/images/malware-analysis/gandcrab/33.png)

![An assembled host and GIF path in debugger memory](/assets/images/malware-analysis/gandcrab/31.png)

The request code passes `POST` to `HttpOpenRequestW` and then calls `HttpSendRequestW`.

![The POST method and the call to HttpSendRequestW](/assets/images/malware-analysis/gandcrab/40.png)

Wireshark captured a `GET /` request to a different host. Both the method and the path differ, so this packet does not establish that the sample sent a request for the GIF path shown above.

![The request line and Host header captured by Wireshark](/assets/images/malware-analysis/gandcrab/39.png)

### The five letters on the ransom note and wallpaper

To name the ransom note, GandCrab converts the extension to uppercase and appends `-DECRYPT.html`.

![Formatting the ransom note path and writing its contents](/assets/images/malware-analysis/gandcrab/58.png)

It formats the path as `%s\%s-DECRYPT.html`, then creates and writes the note using `CreateFileW` and `WriteFile`.

![The ransom note path passed to CreateFileW](/assets/images/malware-analysis/gandcrab/59.png)

In the lab, the resulting path was `C:\HLJYH-DECRYPT.html`. Its five-letter prefix came from the `ext` registry value.

![The GandCrab version and extension in the Korean ransom note](/assets/images/malware-analysis/gandcrab/65.png)

The sample also opens a BMP file in the temporary directory and calls `SystemParametersInfoW` to set the desktop background.

![Opening the BMP file in the temporary directory](/assets/images/malware-analysis/gandcrab/62.png)

![Arguments passed to SystemParametersInfoW to change the wallpaper](/assets/images/malware-analysis/gandcrab/63.png)

## Indicators of compromise

| Type | Value | Observed in |
|---|---|---|
| Sample SHA-256 | `d77378dcc42b912e514d3bd4466cdda050dda9b57799a6c97f70e8489dd8c8d0` | Sample executable |
| Mutex | `Global\XlAKFoxSKGOfSGOoSFOOFNOLPE` | Argument to OpenMutexW |

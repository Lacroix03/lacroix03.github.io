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

Running GandCrab 5.0 displays the message `ENCRYPTED BY GANDCRAB 5.0` and a ransom note named `HLJYH-DECRYPT.html`.

GandCrab spread worldwide as ransomware-as-a-service (RaaS) from early 2018 to mid-2019.

![The lab desktop after GandCrab changed the wallpaper](/assets/images/malware-analysis/gandcrab/64.png)


## Static analysis

Detect It Easy identifies the file format as PE32, the architecture as I386, and the compiler as Microsoft Visual C/C++ 18.00.21005 from Visual Studio 2013.

![File format, architecture and compiler signature in Detect It Easy](/assets/images/malware-analysis/gandcrab/detect-it-easy.png)

The `TimeDateStamp` is September 24, 2018 at 07:47:02 UTC.

![The timestamp and machine type in the PE file header](/assets/images/malware-analysis/gandcrab/01.png)


## Behavioral analysis

### Checking the keyboard layout

The sample reads the value named `1` under `HKCU\Keyboard Layout\Preload`. On this PC, `00000412` indicates the Korean keyboard layout.

![The Korean layout identifier registered under Keyboard Layout Preload](/assets/images/malware-analysis/gandcrab/07.png)

`00000419` identifies the Russian keyboard layout. If the Russian layout is configured, the process exits before the main malicious activity begins.
This comparison appears to screen targets by the language the user of the infected PC uses. If the user falls outside the target group, the sample stops.

![The Russian and Korean layout identifiers passed to lstrcmpiW](/assets/images/malware-analysis/gandcrab/11.png)


### The kill switch and machine-specific `.lock` names

The sample creates a mutex whose name varies by machine. In the debugger, `GetVolumeInformationW` queries `C:\`. The subsequent string-formatting code uses a value obtained from the volume and a format string containing `ahnlab`.

![The volume information query for the C drive](/assets/images/malware-analysis/gandcrab/15.png)

![The volume-derived value and format string used by wsprintfW](/assets/images/malware-analysis/gandcrab/14.png)

After this processing, the name passed to `CreateMutexW` was `Global\8A5BADBEE36955079582.lock`.

![Global mutex name passed to CreateMutexW](/assets/images/malware-analysis/gandcrab/17.png)

![Lock file path on the C drive passed to CreateFileW](/assets/images/malware-analysis/gandcrab/54.png)

* What is a kill switch?
A kill switch stops the ransomware if it finds a particular file or mutex before encryption begins. AhnLab confirmed that this condition could be used to block encryption in GandCrab 4.x. [AhnLab ASEC’s kill switch analysis](https://asec.ahnlab.com/en/16622/)

### Terminating processes and collecting host information

The sample reads the first entry with `Process32FirstW`, then calls `Process32NextW` to inspect the next process.

![The process enumeration loop](/assets/images/malware-analysis/gandcrab/05.png)


![Program names used in the target comparison](/assets/images/malware-analysis/gandcrab/04.png)

Once it obtains a handle to a target process, it passes the handle to `TerminateProcess` and closes it with `CloseHandle`.

![The handle passed from OpenProcess to TerminateProcess and CloseHandle](/assets/images/malware-analysis/gandcrab/03.png)

It then collects information about the account, computer name, workgroup, language, operating system, and security software.

![Host information fields and their values on the lab machine](/assets/images/malware-analysis/gandcrab/23.png)

The debugger shows `WORKGROUP` in `pc_group`, `ko-KR` in `pc_lang`, and `x64` in `os_bit`. The security software field, `av`, contains `MsMpEng.exe`.

![The separator between pc_user and pc_name in memory](/assets/images/malware-analysis/gandcrab/29.png)

The sample joins these fields and values in heap memory, forming a string such as `pc_user=…&pc_name=…`.

### The random extension and registry values

The extension is a random five-character value that changes with each run. Opening the `ext` value in Registry Editor shows `00` between the period and the letters and between successive letters. Reading the value as UTF-16LE shows where the `HLJYH` on the wallpaper came from.
![The extension stored as binary data in the ext registry value](/assets/images/malware-analysis/gandcrab/46.png)


The code generates an RSA key, and the key data is stored under `HKCU\Software\keys_data\data`.
A call to `CryptGenKey` is followed by a call to `CryptExportKey` to export the key. The values `6` and `7` identify public and private keys, respectively.

![RSA key generation and export calls](/assets/images/malware-analysis/gandcrab/45.png)


![The RSA1 marker and key length in the public registry value](/assets/images/malware-analysis/gandcrab/44.png)


### Traversing and encrypting files

GandCrab encrypts file contents with Salsa20/20, using key material prepared for each file, including a 32-byte key and an 8-byte nonce.

* What is Salsa20/20 encryption?
Salsa20/20 is a fast symmetric stream cipher that repeats its internal operations for 20 rounds during encryption.

When `ReadFile` succeeds and `NumberOfBytesRead`, the number of bytes actually read, is greater than zero, the sample passes that length and the input buffer to `sub_40725A`. The routine performs ten Salsa20/20 double rounds to generate 64-byte blocks of keystream. It XORs the keystream with the data it read and places the result in the output buffer.

![The file processing loop and the separate 0x21C-byte write that follows it](/assets/images/malware-analysis/gandcrab/55.png)

After the read, the file pointer is at the end of the region just read. The code uses `SetFilePointerEx` to move it back by that byte count, then calls `WriteFile` on the same file handle.
The write is the same length as the read, so it replaces the plaintext in that region with an equal length of ciphertext. If the first write fails, the retry path shown in the debugger waits 100 milliseconds before writing again.

The file selection code also compares names and directories. Another debugger view shows a path already assembled with the new extension. What that view establishes is the name the code generated.

![File names checked during target selection](/assets/images/malware-analysis/gandcrab/51.png)


### The hidden host list and the observed HTTP request

XORing each byte of a buffer encoded in the executable with `0x05` reveals a semicolon-delimited list of host names.

![The loop that decodes the host list](/assets/images/malware-analysis/gandcrab/36.png)

![Host names separated by semicolons in the decoded buffer](/assets/images/malware-analysis/gandcrab/38.png)

Candidates for the first directory include `includes` and `wp-content`. The next name resembles an image directory, such as `imgs` or `images`. The sample joins short string fragments to form the file name and appends an extension such as `gif` or `jpg`.

![Two-letter fragments used to assemble the file name](/assets/images/malware-analysis/gandcrab/33.png)

![An assembled host and GIF path in debugger memory](/assets/images/malware-analysis/gandcrab/31.png)

The request code passes `POST` to `HttpOpenRequestW` and then calls `HttpSendRequestW`.

![The POST method and the call to HttpSendRequestW](/assets/images/malware-analysis/gandcrab/40.png)

Wireshark captured a `GET /` request to a different host during the lab. Both the method and the path differ, so this packet cannot be attributed to the request for the GIF path shown above.

![The request line and Host header captured by Wireshark](/assets/images/malware-analysis/gandcrab/39.png)


### The five letters on the ransom note and wallpaper

To name the ransom note, GandCrab converts the extension to uppercase and places it before `-DECRYPT.html`.

![Formatting the ransom note path and writing its contents](/assets/images/malware-analysis/gandcrab/58.png)

It formats the path as `%s\%s-DECRYPT.html`, then writes the note using `CreateFileW` and `WriteFile`.

![The ransom note path passed to CreateFileW](/assets/images/malware-analysis/gandcrab/59.png)

The path passed to the file creation function was `C:\HLJYH-DECRYPT.html`. Its five-letter prefix comes from the `ext` value.

![The GandCrab version and extension in the Korean ransom note](/assets/images/malware-analysis/gandcrab/65.png)

The sample also prepares the wallpaper separately. It opens a BMP file for writing in the temporary folder and calls `SystemParametersInfoW` to change the desktop background.

![Opening the BMP file in the temporary directory](/assets/images/malware-analysis/gandcrab/62.png)


![Arguments passed to SystemParametersInfoW to change the wallpaper](/assets/images/malware-analysis/gandcrab/63.png)



## Indicators of compromise

| Type | Value | Observed in |
|---|---|---|
| Sample SHA-256 | `d77378dcc42b912e514d3bd4466cdda050dda9b57799a6c97f70e8489dd8c8d0` | Sample executable |
| Mutex | `Global\XlAKFoxSKGOfSGOoSFOOFNOLPE` | |

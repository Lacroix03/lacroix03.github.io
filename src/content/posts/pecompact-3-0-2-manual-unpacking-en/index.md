---
title: "PECompact 3.0.2 Manual Unpacking"
published: 2024-11-03
tags: ["PECompact", "Malware Analysis", "Reverse Engineering"]
category: "Malware Analysis"
lang: "en"
urlSlug: "pecompact-3-0-2-manual-unpacking"
translationKey: "pecompact-3-0-2-manual-unpacking"
---

## 1. Overview

Executable packers compress a program's code and data. In a malware sample, packing can also hide the strings, imports, and instructions an analyst would ordinarily inspect on disk. In this post, I trace a sample packed with PECompact 3.0.2 from its initial exception handler to the original program, then inspect the recovered image in Scylla and IDA.

## 2. Identifying the packer

I opened the sample in Detect It Easy (DIE). It identified a 32-bit Windows executable packed with PECompact 3.0.2.

![Detect It Easy identifying the sample as a PECompact executable](/posts/pecompact-3-0-2-manual-unpacking/image.png)

Execution begins at the entry point recorded in the packed PE. The code there belongs to the packer. Its loader restores the program in memory, resolves the imports it needs, and transfers control to the program's original entry point (OEP).

![Diagram showing the layout and execution flow of a packed executable](/posts/pecompact-3-0-2-manual-unpacking/image-1.png)

Diagram credit · [snova84 on Naver Blog](https://m.blog.naver.com/snova84/223669393425)

## 3. Tracing the PECompact loader

### 3.1. The entry point and SEH registration

I opened the sample in x32dbg. At the packed entry point, `0x00401000`, the first instructions install a structured exception handling (SEH) record.

![SEH registration at the packed entry point in x32dbg](/posts/pecompact-3-0-2-manual-unpacking/image-2.png)

```asm
mov eax, 00425988h
push eax
push dword ptr fs:[0]
mov dword ptr fs:[0], esp
xor eax, eax
mov dword ptr ds:[eax], ecx
```

On 32-bit x86 Windows, the FS segment provides access to the Thread Environment Block (TEB). `FS:[0]` points to the first record in the current thread's exception handler chain. If a handler asks Windows to continue searching, Windows follows the link to the next record.

```c
typedef struct _EXCEPTION_REGISTRATION_RECORD {
    struct _EXCEPTION_REGISTRATION_RECORD *Next;
    PEXCEPTION_ROUTINE Handler;
} EXCEPTION_REGISTRATION_RECORD;
```

The loader pushes the new handler address and then the previous head of the chain. At that point ESP points to a record with the previous head in `Next` and `0x00425988` in `Handler`. Writing ESP to `FS:[0]` installs it. The SEH chain view in x32dbg shows the new handler.

![Handler 0x00425988 at the head of the SEH chain](/posts/pecompact-3-0-2-manual-unpacking/image-3.png)

The loader then clears EAX and tries to write ECX to address zero, raising an access violation (`0xC0000005`). The debugger receives the first notification. Passing the exception to the program lets Windows dispatch it to the handler. This explains a transition that is easy to miss when reading the disassembly alone. The faulting instruction contains no branch to `0x00425988`.

### 3.2. How the handler rewrites the faulting instruction

I set a breakpoint at `0x00425988` and inspected the handler and its arguments when Windows dispatched the exception.

![Disassembly of the exception handler at 0x00425988](/posts/pecompact-3-0-2-manual-unpacking/image-4.png)

![The four handler arguments on the stack](/posts/pecompact-3-0-2-manual-unpacking/handler-arguments.png)

The handler receives four arguments.

```c
EXCEPTION_DISPOSITION _except_handler(
    EXCEPTION_RECORD *pRecord,
    EXCEPTION_REGISTRATION_RECORD *pFrame,
    CONTEXT *pContext,
    PVOID pDispatcherContext
);
```

The first argument points to an `EXCEPTION_RECORD`. On x86 its fields have the following offsets.

| Offset | Field |
| --- | --- |
| 0x00 | ExceptionCode |
| 0x04 | ExceptionFlags |
| 0x08 | ExceptionRecord |
| 0x0C | ExceptionAddress |
| 0x10 | NumberParameters |
| 0x14 | ExceptionInformation |

In this run, the record starts at `0x001AFAB8`. Its `ExceptionCode` is `0xC0000005`, and its `ExceptionAddress` is `0x00401016`, the address of the instruction that attempted the write.

![Exception code and faulting instruction address in the exception record](/posts/pecompact-3-0-2-manual-unpacking/exception-record.png)

The handler follows the pointer from the stack, reads the faulting instruction's address, and writes to that address.

```asm
mov edx, dword ptr ss:[esp+4]    ; [esp+4] holds 0x001AFAB8
mov edx, dword ptr ds:[edx+C]    ; read ExceptionAddress at 0x001AFAC4
```

```asm
mov byte ptr ds:[edx], E9
```

The two memory captures show the first byte at `0x00401016` changing from `89` to `E9`, the opcode for a jump with a 32-bit relative displacement. The handler then writes the displacement into the next four bytes.

![Bytes at 0x00401016 before the handler patches the instruction](/posts/pecompact-3-0-2-manual-unpacking/before-patch.png)

![The first byte at 0x00401016 after the handler writes E9](/posts/pecompact-3-0-2-manual-unpacking/after-opcode-write.png)

Once both writes are complete, x32dbg decodes the instruction at `0x00401016` as `jmp 0x004259AB`. The instruction on disk at the same location was `mov dword ptr ds:[eax], ecx`.

![The patched instruction decoded as a jump to 0x004259AB](/posts/pecompact-3-0-2-manual-unpacking/patched-jump.png)

The handler ends with `xor eax, eax` and `ret`, returning `ExceptionContinueExecution` (0). In this trace the saved EIP still points to `0x00401016`. When Windows resumes that context, the CPU executes the newly written jump and reaches the loader decoder.

### 3.3. The loader decoder

![The loader decoder's call to VirtualAlloc](/posts/pecompact-3-0-2-manual-unpacking/decoder-allocation.png)

The decoder calls `VirtualAlloc` to allocate a buffer. The `dwSize` argument specifies its size in bytes.

```c
LPVOID VirtualAlloc(
    LPVOID lpAddress,
    SIZE_T dwSize,
    DWORD flAllocationType,
    DWORD flProtect
);
```

The next routine reads the packed loader and writes its output into the new buffer.

![Conditional branches and byte operations in the decompression routine](/posts/pecompact-3-0-2-manual-unpacking/loader-decompression.png)

The routine calls `0x0042593A` repeatedly and uses conditional branches such as `jae` and `jne` to revisit earlier instructions. The data movement helps explain what the loop does. `lodsb` reads a byte from the address in ESI into AL, and `stosb` writes AL to the address in EDI.

EDI points into the newly allocated buffer, and the decoder later calls the code written there. Together, those observations suggest that the routine seen at `0x004258C8` decompresses the loader. I used Ctrl+F9 in x32dbg to run to the routine's return. The previously empty buffer now contained the bytes shown below.

![The allocated buffer after the decoder has written the loader into it](/posts/pecompact-3-0-2-manual-unpacking/decoded-loader.png)

### 3.4. The primary loader

At `0x00425A26`, the decoder executes `call edi`, invoking the primary loader in the new memory region. This is where the sample starts restoring the original program's code and data.

![The decoder invoking the recovered primary loader with call edi](/posts/pecompact-3-0-2-manual-unpacking/primary-loader-call.png)

The primary loader decompresses the program and fills in its import address table (IAT). Both calls are visible in the disassembly below.

![Calls to the decompression and import-resolution routines in the primary loader](/posts/pecompact-3-0-2-manual-unpacking/primary-loader-routines.png)

After decompression, x32dbg's string search finds `SeDebugPrivilege`, `CommonProgramFiles`, and other strings referenced by the recovered code.

![Privilege and file path strings visible after decompression](/posts/pecompact-3-0-2-manual-unpacking/restored-strings.png)

The import-resolution routine calls `GetProcAddress`. In the capture below, EAX holds the address of `Process32First`. The following `mov [esi], eax` and `mov [edx], eax` instructions write that address to memory.

![Stores of the address returned by GetProcAddress](/posts/pecompact-3-0-2-manual-unpacking/import-resolution.png)

![Resolved function addresses in the IAT memory dump](/posts/pecompact-3-0-2-manual-unpacking/iat-entries.png)

## 4. Confirming recovery of the original code

![HTTP headers and domain strings referenced by instructions in the restored program](/posts/pecompact-3-0-2-manual-unpacking/program-strings.png)

The restored instructions now reference recognizable program data, including HTTP headers and domain names. To see how execution reaches this code, I followed the primary loader back to its caller.

![The decoder restoring registers before its final jmp eax](/posts/pecompact-3-0-2-manual-unpacking/loader-handoff.png)

When the primary loader returns, execution resumes at the instruction after the decoder's `call edi`. The decoder saves the destination in EAX with `mov eax, esi`, restores registers from the stack, and transfers control to the original program with `jmp eax` at `0x00425A4A`.

## 5. Dumping the image and rebuilding imports

The unpacked code is now present in process memory. I used Scylla to capture the PE image and reconstruct the import information for the file on disk.

| Scylla operation | Purpose |
| --- | --- |
| Dump | Writes the PE image from process memory to a file |
| Fix Dump | Rebuilds the import-related structures in the dumped PE |

The live IAT contains function addresses resolved for this process. DLL load addresses can change between runs under ASLR, and packing can remove or alter the original import directory. Scylla maps the resolved addresses back to their DLLs and functions so the reconstructed file can describe its imports.

![Scylla's import tree and results for the dumped sample](/posts/pecompact-3-0-2-manual-unpacking/scylla-imports.png)

Scylla shows an OEP of `0x004098E0` and an IAT starting at `0x0040E000`. Its log reports 96 valid APIs and zero missed APIs.

## 6. Inspecting the dump in IDA

![Function list and disassembly from the recovered PE in IDA](/posts/pecompact-3-0-2-manual-unpacking/ida-dump.png)

I opened the dump in IDA and inspected the recovered functions. The selected function, `sub_409A90`, takes an argument from the stack, stores it in a global variable, and returns. With the original instructions available, individual functions can now be analyzed directly.

## References

[ggn0 on Tistory](https://ggn0.tistory.com/101)

[nopsled on Tistory](https://nopsled.tistory.com/87)

[snova84 on Naver Blog](https://m.blog.naver.com/snova84/223669393425)

[Bitsum's PECompact loader documentation](https://bitsum.com/pec2av.htm)

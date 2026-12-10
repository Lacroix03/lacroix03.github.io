---
title: "PECompact 3.0.2 Manual Unpacking"
published: 2024-11-03
tags: ["PECompact", "Malware Analysis", "Reverse Engineering"]
category: "Malware Analysis"
lang: "en"
urlSlug: "pecompact-3-0-2-manual-unpacking"
translationKey: "pecompact-3-0-2-manual-unpacking"
---

# index

# PECompact 3.0.2 Manual Unpacking

# 1. Overview

Packing is a technique used to reduce the size of an executable or protect its code and data. Malware also uses packing to hide strings, import information, and the code that implements its malicious behavior, making static analysis more difficult.

In this post, I analyze the packer's execution flow in a malware sample packed with PECompact 3.0.2 and examine the original code and import information restored in memory.

## 2. Checking whether the binary is packed

I used Detect It Easy (DIE) to check the basic information about the binary.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/image.png)

The binary is a 32-bit Windows executable packed with PECompact 3.0.2.

When the packed binary runs, the packer's loader code executes first. The loader restores the compressed code and data in memory, processes the imports needed to run the program, and then passes control to the original program.

![Source: Naver Blog [https://m.blog.naver.com/snova84/223669393425](https://m.blog.naver.com/snova84/223669393425)](/posts/pecompact-3-0-2-manual-unpacking/image-1.png)

Source: Naver Blog [https://m.blog.naver.com/snova84/223669393425](https://m.blog.naver.com/snova84/223669393425)

It is therefore important to distinguish the entry point seen in the packed file from the OEP (Original Entry Point), where the original program begins execution.

## 3. PECompact loader analysis

### 3.1. Entry point and SEH registration

I used x32dbg to inspect the binary's entry point.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/image-2.png)

At the entry point, `0x00401000`, I found the following code.

```nasm
mov eax, 00425988h
push eax
push dword ptr fs:[0]
mov dword ptr fs:[0], esp
xor eax, eax
mov dword ptr ds:[eax], ecx
```

This code accesses `FS:[0]` to register a new SEH (Structured Exception Handling) record. It then sets EAX to zero and attempts to write data to that address. This raises an access violation (0xC0000005).

- What is SEH?
    
    It is the exception handling system provided by Windows. 
    
    When an exception occurs while a process is running, the OS lets the process handle it. If the process has an exception handler and handles the exception, execution continues. Otherwise, the OS invokes the default exception handler and terminates the process.
    
    During debugging, the debugger has control over almost every aspect of the process being debugged, including exception handling. It can handle an exception itself or let the process handle it if the process already has an SEH handler for it.
    

SEH is organized as a chain. If the first exception handler cannot handle the exception, it passes to the next handler. The chain is implemented as a linked list of Exception Registration Record structures.

On 32-bit Windows, the FS segment register is used to access the TEB (Thread Environment Block), and `FS:[0]` points to the current thread's Exception Registration Record.

An Exception Registration Record has the following structure.

```
typedef struct _EXCEPTION_REGISTRATION_RECORD {
    struct _EXCEPTION_REGISTRATION_RECORD *Next;
    PEXCEPTION_ROUTINE Handler;
} EXCEPTION_REGISTRATION_RECORD;
```

Next is the address of the previous Exception Registration Record. Handler is the address of the exception handling function called when an exception occurs.

The code at the entry point saves the existing SEH record and the address of the new handler on the stack, then sets `FS:[0]` to the current value of ESP.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/image-3.png)

When I checked the SEH chain, I found that `0x00425988` had been registered as the new exception handler.

I found that PECompact deliberately raises an exception like this and uses the registered exception handler to redirect execution.

The transfer takes place through the operating system's exception handling mechanism, which makes it harder to follow in static analysis than a conventional JMP or CALL. Dynamic analysis is therefore needed to trace what happens.

### 3.2. The exception handler and self-modifying code

I set a breakpoint on the registered exception handler and inspected the code.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/image-4.png)

At this point, the function arguments are laid out as shown below.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/handler-arguments.png)

The SEH exception handler function is defined as follows.

```c
EXCEPTION_DISPOSITION _except_handler
(
			EXCEPTION_RECORD    *pRecord,
			EXCEPTION_REGISTRATION_RECORD    *pFrame,
			CONTEXT   *pContext,
			PVOID    pValue
); 
```

The exception handler's first argument is a pointer to an EXCEPTION_RECORD structure.

On a 32-bit system, the main fields of EXCEPTION_RECORD are as follows.

| Offset | Field |
| --- | --- |
| 0x00 | ExceptionCode |
| 0x04 | ExceptionFlags |
| 0x08 | ExceptionRecord |
| 0x0C | ExceptionAddress |
| 0x10 | NumberParameters |
| 0x14 | ExceptionInformation |

Looking at the record in memory, I could see that ExceptionCode was `0xC0000005` and ExceptionAddress was `0x00401016`.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/exception-record.png)

From this, we can infer that the code reads the ExceptionAddress field of EXCEPTION_RECORD to obtain the address of the instruction that raised the exception.

Inside the handler, the following instructions access the exception information passed to it.

```nasm
mov edx, dword ptr ss:[esp+4]    ; esp+4 = 0x1AFAB8(EXCEPTION_RECORD)
mov edx, dword ptr ds:[edx+C]    ; edx+C = 0x1AFA88+0xC(ExceptionAddress)
```

The handler then changes the contents of that memory location. This is self-modifying code.

```nasm
mov byte ptr ds:[edx], E9
```

E9 is the opcode for jmp. 

![image.png](/posts/pecompact-3-0-2-manual-unpacking/before-patch.png)

![image.png](/posts/pecompact-3-0-2-manual-unpacking/after-opcode-write.png)

With self-modifying code, the instructions on disk can differ from the instructions actually executed in memory, so the changes need to be tracked during dynamic analysis.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/patched-jump.png)

When I followed the code in the disassembler, I could see that the instruction that originally raised the exception, `mov dword ptr ds:[eax], ecx`, had changed to `jmp 0x004259AB`.

To summarize,

The PECompact packer uses SEH to control the program's execution flow. It first registers a function as an exception handler, then deliberately raises an access violation to pass control to that handler.

The exception handler uses self-modifying code to change the original instruction to `JMP 0x004259AB`. Once exception handling finishes and execution returns to the context in which the exception occurred, the CPU executes the instruction now at the faulting address, `JMP 0x004259AB`.

### 3.3. Analyzing the loader decoder

![image.png](/posts/pecompact-3-0-2-manual-unpacking/decoder-allocation.png)

The code in this region calls the VirtualAlloc API.

VirtualAlloc allocates dwSize bytes of virtual memory. Its function prototype is shown below.

```
LPVOID VirtualAlloc(
    LPVOID lpAddress,
    SIZE_T dwSize,
    DWORD flAllocationType,
    DWORD flProtect
);
```

After allocating this space, the code decompresses the packed loader into it.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/loader-decompression.png)

A look at the code shows repeated calls to the function at `42593A` and a loop that uses conditional branches such as `jae` and `jne`. The routine also uses stosb and lodsb to read data from the memory pointed to by esi and write data to the memory pointed to by edi.

In particular, edi holds the address of the memory region allocated earlier. From this we can see that the routine reads existing data, performs a series of operations on it, and writes the result into the newly allocated region.

The loop, the pattern of memory reads and writes, and the fact that the result is stored in newly allocated memory suggest that the function at `0x4258c8` is a decompression routine.

Pressing Ctrl+F9 to run to the end of the decompression routine shows that the previously empty region has been filled with data, as shown below. 

![image.png](/posts/pecompact-3-0-2-manual-unpacking/decoded-loader.png)

### 3.4. Analyzing the primary loader

After the loader has been decompressed, execution moves to this region of virtual memory. This is where the actual code is restored.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/primary-loader-call.png)

The loader's work falls into two main stages, decompression and IAT reconstruction.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/primary-loader-routines.png)

Searching for strings after the decompression routine has run shows that they have been restored, as seen below.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/restored-strings.png)

The IAT reconstruction routine uses the GetProcAddress API. The actual function addresses can be seen being stored below.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/import-resolution.png)

![image.png](/posts/pecompact-3-0-2-manual-unpacking/iat-entries.png)

## 4. Checking that the original code has been restored

![image.png](/posts/pecompact-3-0-2-manual-unpacking/program-strings.png)

After the loader runs, the strings are visible again.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/loader-handoff.png)

Toward the end, the code restores several registers from the stack and then performs a jump.

## 5. Dumping memory and reconstructing import information

The original program restored in process memory has a different form from the packed binary on disk.

Scylla can extract this in-memory PE image and reconstruct its import information.

Dump and Fix Dump perform the following operations.

| Function | Description |
| --- | --- |
| Dump | Extracts the PE image from process memory to a file |
| Fix Dump | Reconstructs the import-related structures in the dumped PE file |

The in-memory IAT can contain the actual virtual addresses of API functions resolved during execution.

These addresses can change with ASLR and with the locations where DLLs are loaded. Packing can also remove or alter the original Import Directory.

Reconstructing the imports records the DLL and function information corresponding to these memory addresses in the PE structure.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/scylla-imports.png)

## 6. Opening the dump in IDA

![image.png](/posts/pecompact-3-0-2-manual-unpacking/ida-dump.png)

When I opened it in IDA, it decompiled correctly. With the original code restored, the binary can now be analyzed to see what the program actually does.

## References

[https://ggn0.tistory.com/101](https://ggn0.tistory.com/101)

[https://nopsled.tistory.com/87](https://nopsled.tistory.com/87)

[https://m.blog.naver.com/snova84/223669393425](https://m.blog.naver.com/snova84/223669393425)

[https://bitsum.com/pec2av.htm?utm_source=chatgpt.com](https://bitsum.com/pec2av.htm?utm_source=chatgpt.com)
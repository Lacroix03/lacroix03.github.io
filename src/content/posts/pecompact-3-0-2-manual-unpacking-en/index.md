---
title: "PECompact 3.0.2 Manual Unpacking"
published: 2024-11-03
tags: ["PECompact", "Malware Analysis", "Reverse Engineering"]
category: "Malware Analysis"
lang: "en"
urlSlug: "pecompact-3-0-2-manual-unpacking"
translationKey: "pecompact-3-0-2-manual-unpacking"
---

# PECompact 3.0.2 Manual Unpacking

# 1. Overview

Executable packers can reduce file size or protect a program’s code and data. Malware authors also use packing to conceal strings, imports, and the code that implements malicious behavior, making static analysis more difficult.

In this post, I trace the loader in a malware sample packed with PECompact 3.0.2 and examine the original code and imports as they appear in memory.

## 2. Identifying the packer

I inspected the binary with Detect It Easy (DIE).

![image.png](/posts/pecompact-3-0-2-manual-unpacking/image.png)

DIE identifies the sample as a 32-bit Windows executable packed with PECompact 3.0.2.

When the executable starts, control first passes to the packer’s loader. The loader restores the compressed code and data in memory, resolves the imports the application needs, and transfers control to the original program.

![Packing diagram, credited to snova84 on Naver Blog](/posts/pecompact-3-0-2-manual-unpacking/image-1.png)


The entry point recorded in the packed file and the original entry point (OEP) therefore mark two different stages of execution.

## 3. Tracing the PECompact loader

### 3.1. Entry point and SEH registration

I opened the sample in x32dbg and inspected its entry point.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/image-2.png)

Execution begins at `0x00401000` with these instructions.

```
mov eax, 00425988h
push eax
push dword ptr fs:[0]
mov dword ptr fs:[0], esp
xor eax, eax
mov dword ptr ds:[eax], ecx
```

This sequence registers a new structured exception handling (SEH) record through `FS:[0]`.

On 32-bit Windows, the FS segment register provides access to the Thread Environment Block (TEB). At offset zero is a pointer to the head of the current thread’s exception registration chain.

Each exception registration record has the following layout.

```
typedef struct _EXCEPTION_REGISTRATION_RECORD {
    struct _EXCEPTION_REGISTRATION_RECORD *Next;
    PEXCEPTION_ROUTINE Handler;
} EXCEPTION_REGISTRATION_RECORD;
```

`Next` points to the previous record. `Handler` points to the routine Windows calls when an exception occurs.

The loader pushes the new handler address and the previous head of the chain onto the stack. It then writes ESP to `FS:[0]`, installing the new record at the head of the chain.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/image-3.png)

In x32dbg’s SEH chain view, the registered handler was at `0x00425988`, inside the sample’s module.

The next instructions zero EAX and attempt to write through it. On a typical Windows system, writing to address zero raises an access violation (`0xC0000005`).

PECompact deliberately triggers this exception to transfer control to the registered handler.

Following that transfer in a static disassembly is difficult because Windows dispatches the exception and the faulting instruction contains no explicit branch to the handler.

### 3.2. Exception handler and self-modifying code

I followed the registered handler in the debugger.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/image-4.png)

The handler resides in the resource section (`.rsrc`).

Its opening instructions read the exception information passed by Windows.

```
mov edx, dword ptr ss:[esp+4]
mov edx, dword ptr ds:[edx+C]
```

The handler’s first argument is a pointer to an `EXCEPTION_RECORD`.

On 32-bit Windows, the relevant fields have the following offsets.

| Offset | Field |
| --- | --- |
| 0x00 | ExceptionCode |
| 0x04 | ExceptionFlags |
| 0x08 | ExceptionRecord |
| 0x0C | ExceptionAddress |
| 0x10 | NumberParameters |
| 0x14 | ExceptionInformation |

Reading offset `0x0C` retrieves `ExceptionAddress`, the address of the instruction that raised the exception.

The handler then modifies the contents of that memory location.

This is self-modifying code. The program rewrites its own instructions at runtime.

As a result, the instructions in the file on disk can differ from those the CPU executes in memory. The initial disassembly gives only a partial view of the execution path.

In this sample, the exception redirects execution to the code that performs the rewrite.

### 3.3. Memory allocation

Execution then moves outside the original PE image to the `0x0069xxxx` address range.

**[Figure 5. The loader calls VirtualAlloc]**

Code in this region calls `VirtualAlloc`.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/image-5.png)

The function takes four arguments.

```
LPVOID VirtualAlloc(
    LPVOID lpAddress,
    SIZE_T dwSize,
    DWORD flAllocationType,
    DWORD flProtect
);
```

I observed the following arguments at the call site.

| Parameter | Value |
| --- | --- |
| lpAddress | NULL |
| dwSize | Supplied through a register |
| flAllocationType | MEM_COMMIT (0x1000) |
| flProtect | PAGE_READWRITE (0x04) |

The loader saves the returned address in its own data area.

The allocation is readable and writable, suggesting that the loader may use it as a buffer while processing data.

### 3.4. Import Resolution

![image.png](/posts/pecompact-3-0-2-manual-unpacking/image-6.png)

During execution, EAX held the address of `PathFileExistsA` from `shlwapi.dll`.

As execution continued, EAX also held addresses of functions from other DLLs. This pattern suggests that the loader was rebuilding the import address table (IAT).

## 4. Evidence of original code recovery

![image.png](/posts/pecompact-3-0-2-manual-unpacking/image-7.png)

Near the end of the loader, a sequence of instructions restores several registers from the stack and performs an indirect jump.

This appears to restore the CPU state used by the loader and transfer control to another code region.

At this point I had evidence that the original code was present in memory. The exact OEP address still required verification.

## 5. Dumping the image and rebuilding imports

The restored program in memory differs from the packed executable on disk.

Scylla can extract the PE image from process memory and reconstruct its import information.

**[Figure 10. Scylla]**

Scylla provides two operations for this step.

| Operation | Purpose |
| --- | --- |
| Dump | Write the PE image from process memory to a file |
| Fix Dump | Rebuild import-related structures in the dumped PE |

The in-memory IAT can contain the virtual addresses of API functions resolved at runtime.

Those addresses depend on ASLR and where each DLL is loaded. Packing can also remove or alter the original import directory.

Import reconstruction maps the resolved addresses back to their DLLs and functions and records that information in the PE.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/image-8.png)

To verify the result, inspect the PE structures and check that API references resolve correctly.

## 6. Static analysis in IDA

![image.png](/posts/pecompact-3-0-2-manual-unpacking/image-9.png)

I opened the dumped binary in IDA and confirmed that the recovered code decompiled successfully. With the original code available, I could examine what the program actually does.


## References

https://ggn0.tistory.com/101

https://nopsled.tistory.com/87

[https://m.blog.naver.com/snova84/223669393425](https://m.blog.naver.com/snova84/223669393425)

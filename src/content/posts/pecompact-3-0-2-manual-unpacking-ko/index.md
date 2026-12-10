---
title: "PECompact 3.0.2 Manual Unpacking"
published: 2024-11-03
tags: ["PECompact", "Malware Analysis", "Reverse Engineering"]
category: "Malware Analysis"
lang: "ko"
urlSlug: "pecompact-3-0-2-manual-unpacking"
translationKey: "pecompact-3-0-2-manual-unpacking"
---

# index

# PECompact 3.0.2 Manual Unpacking

# 1. 개요

패킹(Packing)은 실행 파일의 크기를 줄이거나 내부 코드 및 데이터를 보호하기 위해 사용되는 기법이다. 악성코드에서는 문자열, Import 정보, 실제 악성 행위가 구현된 코드를 은닉하여 정적 분석을 어렵게 만드는 목적으로도 사용된다.

본 포스팅에서는 PECompact 3.0.2로 패킹된 악성코드를 대상으로 패커의 실행 흐름을 분석하고, 메모리상에 복원되는 원본 코드와 Import 정보를 확인한다.

## 2. 패킹 여부 확인

Detect It Easy(DIE)를 이용하여 대상 바이너리의 기본 정보를 확인하였다.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/image.png)

해당 바이너리는 PECompact 3.0.2로 패킹된 32비트 Windows 실행 파일이다.

패킹된 바이너리는 실행 시 원본 프로그램의 코드가 아닌 패커의 Loader 코드가 먼저 실행된다. Loader는 압축된 코드와 데이터를 메모리상에 복원하고, 프로그램 실행에 필요한 Import 정보를 처리한 후 원본 프로그램으로 제어권을 전달한다.

![출처: 네이버 블로그 [https://m.blog.naver.com/snova84/223669393425](https://m.blog.naver.com/snova84/223669393425)](/posts/pecompact-3-0-2-manual-unpacking/image-1.png)

출처: 네이버 블로그 [https://m.blog.naver.com/snova84/223669393425](https://m.blog.naver.com/snova84/223669393425)

따라서 패킹된 상태에서 확인되는 Entry Point와 원본 프로그램의 실행 시작 지점인 OEP(Original Entry Point)를 구분할 필요가 있다.

## 3. PECompact Loader 분석

### 3.1. Entry Point 및 SEH 등록

x32dbg를 이용하여 대상 바이너리의 Entry Point를 확인하였다.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/image-2.png)

Entry Point인 `0x00401000`에서는 다음과 같은 코드가 확인된다.

```nasm
mov eax, 00425988h
push eax
push dword ptr fs:[0]
mov dword ptr fs:[0], esp
xor eax, eax
mov dword ptr ds:[eax], ecx
```

해당 코드에서는 `FS:[0]`에 접근하여 새로운 SEH(Structured Exception Handling) 레코드를 등록한다. 그리고 이후 EAX를 0으로 초기화하고 해당 주소에 데이터를 쓰는 명령어가 실행된다. 이는 Access Violation(0xC0000005) 예외를 발생시키는 연산이다.

- SEH란?
    
    윈도우 운영체제에서 제공하는 예외 처리 시스템이다. 
    
    OS는 프로세스 실행 중에 예외가 발생하면 프로세스에게 처리를 맡긴다. 만약 예외 처기가 구현되어있다면 해당 예외를 잘 처리한 후 계속 실행되고, 그렇지 않다면 OS는 기본 예외 처리기를 동작시켜 프로세스를 종료시킨다.
    
    디버깅 중이라면, 디버거는 디버기 프로세스에 대한 거의 모든 소유권을 가지고 있으므로 예외 처리 또한 관리하게 된다. 예외를 직접 처리하거나, 이미 내부에 SEH가 존재해 예외를 처리할 수 있다면 그대로 자체 해결하게 할 수 있다.
    

SEH는 체인 형태로 구성되어 있으며, 첫 번째 예외 처리기에서 해당 예외를 처리하지 못하면 다음 예외 처리기로 예외를 넘겨주는 형식이다. 기술적으로 Exception Registration Record 구조체 연결 리스트 형태로 구현된다.

32비트 Windows 환경에서 FS 세그먼트 레지스터는 TEB(Thread Environment Block)에 접근하는 데 사용되며, `FS:[0]`은 현재 스레드의 Exception Registration Record를 가리킨다.

Exception Registration Record는 다음과 같은 구조를 가진다.

```
typedef struct _EXCEPTION_REGISTRATION_RECORD {
    struct _EXCEPTION_REGISTRATION_RECORD *Next;
    PEXCEPTION_ROUTINE Handler;
} EXCEPTION_REGISTRATION_RECORD;
```

Next는 이전 Exception Registration Record의 주소를, Handler는 예외 발생 시 호출될 예외 처리 함수의 주소를 나타낸다.

Entry Point의 코드에서는 기존 SEH 레코드와 새로운 Handler 주소를 스택에 저장하고, `FS:[0]`을 현재 ESP로 변경한다.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/image-3.png)

SEH 체인을 확인한 결과, `0x00425988`이 새롭게 Exception Handler로 등록되어 있음을 확인하였다.

조사해보니 PECompact는 이와 같이 의도적으로 예외를 발생시키고 등록된 Exception Handler를 통해 제어 흐름을 전환하는 방식을 사용한다.

일반적인 JMP 또는 CALL 명령어를 통한 분기와 달리 운영체제의 예외 처리 메커니즘을 이용하므로, 정적 분석만으로는 실행 흐름을 파악하기 어렵다. 따라서 동적분석을 통해 동작을 분석해야 한다.

### 3.2. Exception Handler 및 Self-Modifying Code

등록된 Exception Handler에 bp를 걸고 코드를 확인하였다.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/image-4.png)

이때 함수 인자를 보면 다음과 같이 구성되어 있다.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/handler-arguments.png)

SEH의 예외 처리기 함수 정의는 다음과 같다.

```c
EXCEPTION_DISPOSITION _except_handler
(
			EXCEPTION_RECORD    *pRecord,
			EXCEPTION_REGISTRATION_RECORD    *pFrame,
			CONTEXT   *pContext,
			PVOID    pValue
); 
```

Exception Handler의 첫 번째 인자는 EXCEPTION_RECORD 구조체에 대한 포인터이다.

32비트 환경에서 EXCEPTION_RECORD의 주요 필드는 다음과 같다.

| Offset | Field |
| --- | --- |
| 0x00 | ExceptionCode |
| 0x04 | ExceptionFlags |
| 0x08 | ExceptionRecord |
| 0x0C | ExceptionAddress |
| 0x10 | NumberParameters |
| 0x14 | ExceptionInformation |

실제 메모리로 확인해보면 ExceptionCode는 `0xC0000005`, ExceptionAddress는 `0x00401016`으로 되어있는 것을 확인할 수 있다.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/exception-record.png)

따라서 위 코드는 EXCEPTION_RECORD의 ExceptionAddress 필드를 참조하여 예외가 발생한 명령어의 주소를 획득하는 것으로 해석할 수 있다.

Handler 내부에서는 전달받은 예외 정보에 접근하는 코드가 확인된다.

```nasm
mov edx, dword ptr ss:[esp+4]    ; esp+4 = 0x1AFAB8(EXCEPTION_RECORD)
mov edx, dword ptr ds:[edx+C]    ; edx+C = 0x1AFA88+0xC(ExceptionAddress)
```

이후 Handler에서는 해당 메모리 영역의 내용을 변경하는 코드가 확인된다. 즉 self-modifying 코드이다.

```nasm
mov byte ptr ds:[edx], E9
```

E9는 opcode로 jmp에 해당한다. 

![image.png](/posts/pecompact-3-0-2-manual-unpacking/before-patch.png)

![image.png](/posts/pecompact-3-0-2-manual-unpacking/after-opcode-write.png)

Self-Modifying Code가 적용된 경우 디스크상에 존재하는 명령어와 실제 메모리상에서 실행되는 명령어가 달라지므로, 동적 분석과정에서 변화되는 코드들을 계속 관찰해야한다.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/patched-jump.png)

disassembler 화면에서 따라가보니, 기존에 `mov dword ptr ds:[eax], ecx`로 예외를 발생시키던 코드가 `jmp 0x004259AB`로 바뀐 것을 확인할 수 있었다.

정리해보면,

PECompact 패커는 SEH를 이용해 프로그램의 실행 흐름을 제어한다. 먼저 특정 함수를 예외 처리 핸들러로 등록한 뒤, 의도적으로 Access Violation을 발생시켜 해당 핸들러로 제어권을 전달한다.

예외 처리 핸들러는 Self-Modifying Code 기법으로 기존 명령어를 `JMP 0x004259AB`로 변경한다. 이후 예외 처리가 완료되고 예외 발생 당시의 실행 컨텍스트로 돌아왔을 때, CPU는 예외가 발생했던 위치, 즉 `JMP 0x004259AB` 명령어를 실행시키게 된다.

### 3.3. Loader Decoder 동작 분석

![image.png](/posts/pecompact-3-0-2-manual-unpacking/decoder-allocation.png)

해당 영역에서는 VirtualAlloc API를 호출하는 코드가 확인된다.

VirtualAlloc함수는 dwSize만큼 가상 메모리에 공간을 할당하는 함수이다. 함수 원형은 다음과 같다.

```
LPVOID VirtualAlloc(
    LPVOID lpAddress,
    SIZE_T dwSize,
    DWORD flAllocationType,
    DWORD flProtect
);
```

공간을 할당한 이후에는, 압축되어있던 loader를 할당된 공간에 풀어 저장하는 흐름이 이어진다.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/loader-decompression.png)

코드를 대략적으로 살펴보면 `42593A`함수가 반복 호출되고 `jae`, `jne`등 조건분기 명령어들을 이용해 반복적으로 수행되는 루틴이 있는 것을 확인할 수 있다. 그리고 stosb와 lodsb 명령어로 esi가 가리키는 메모리에서 데이터를 읽고, edi가 가리키는 메모리에 데이터를 기록하는 동작이 관찰된다.

특히 edi 레지스터에는 앞서 동적으로 할당한 메모리 영역의 주소가 저장되어있다. 이를 통해 기존 데이터를 읽어 일련의 연산을 수행한 후, 그 결과를 새롭게 할당한 메모리 영역에 기록하는 구조임을 알 수 있다.

즉 이러한 반복되는 루틴, 메모리를 읽고 쓰는 패턴, 그리고 새롭게 할당된 공간에 저장된다는 점을 통해 `0x4258c8`함수는 압축해제 루틴인 것으로 추측할 수 있다.

Ctrl+F9를 눌러 압축 해제 루틴 끝으로 가면, 비었던 공간에 이렇게 값이 채워진 것을 확인할 수 있다. 

![image.png](/posts/pecompact-3-0-2-manual-unpacking/decoded-loader.png)

### 3.4. Primary loader 동작 분석

loader를 압축해제한 이후에, 이 가상 공간으로 실행 흐름을 옮긴다. 실제 코드를 복원하는 과정이다.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/primary-loader-call.png)

loader의 동작은 크게 압축 해제, IAT 복구 과정으로 진행된다.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/primary-loader-routines.png)

압축 해제 루틴이 실행된 이후, 문자열을 검색해보면 다음과 같이 복원되어 있는 것을 확인할 수 있다.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/restored-strings.png)

IAT 복구 루틴에서는 GetProcAddress api가 사용되는데, 아래와 같이 실제 함수 주소들이 저장되고 있는 것을 확인할 수 있다.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/import-resolution.png)

![image.png](/posts/pecompact-3-0-2-manual-unpacking/iat-entries.png)

## 4. 원본 코드 복원 확인

![image.png](/posts/pecompact-3-0-2-manual-unpacking/program-strings.png)

loader 실행 이후, 문자열들이 복원된 것을 확인할 수 있다.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/loader-handoff.png)

후반부에서는 여러 레지스터를 스택으로부터 복원한 후 점프를 수행하는 코드가 확인된다.

## 5. 메모리 덤프 및 Import 정보 재구성

프로세스 메모리상에 복원된 원본 프로그램은 디스크에 존재하는 패킹된 바이너리와 다른 형태를 가진다.

Scylla는 이러한 메모리상의 PE 이미지를 추출하고 Import 정보를 재구성하는 기능을 제공한다.

Dump와 Fix Dump는 각각 다음과 같은 역할을 수행한다.

| 기능 | 설명 |
| --- | --- |
| Dump | 프로세스 메모리에 존재하는 PE 이미지를 파일로 추출 |
| Fix Dump | 추출된 PE 파일의 Import 관련 구조를 재구성 |

프로세스 메모리상의 IAT에는 실행 과정에서 해석된 API의 실제 가상 주소가 저장될 수 있다.

그러나 이러한 주소는 ASLR 및 DLL 로드 위치의 영향을 받으므로 고정된 값이 아니다. 또한 패킹 과정에서 원본 Import Directory가 손실되거나 변형될 수 있다.

Import 정보의 재구성은 이러한 메모리 주소에 대응하는 DLL과 함수 정보를 PE 구조에 반영하기 위한 과정이다.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/scylla-imports.png)

## 6. IDA로 열어보기

![image.png](/posts/pecompact-3-0-2-manual-unpacking/ida-dump.png)

IDA로 열어 확인해보니 정상적으로 디컴파일된다. 원본 코드가 복원된 바이너리에서는 프로그램의 실제 기능에 대한 분석이 가능해진다.

## 참조

[https://ggn0.tistory.com/101](https://ggn0.tistory.com/101)

[https://nopsled.tistory.com/87](https://nopsled.tistory.com/87)

[https://m.blog.naver.com/snova84/223669393425](https://m.blog.naver.com/snova84/223669393425)

[https://bitsum.com/pec2av.htm?utm_source=chatgpt.com](https://bitsum.com/pec2av.htm?utm_source=chatgpt.com)
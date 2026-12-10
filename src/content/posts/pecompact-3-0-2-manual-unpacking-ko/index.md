---
title: "PECompact 3.0.2 Manual Unpacking"
published: 2024-11-03
tags: ["PECompact", "Malware Analysis", "Reverse Engineering"]
category: "Malware Analysis"
lang: "ko"
urlSlug: "pecompact-3-0-2-manual-unpacking"
translationKey: "pecompact-3-0-2-manual-unpacking"
---

## 1. 개요

패킹(Packing)은 실행 파일의 크기를 줄이거나 내부 코드 및 데이터를 보호하기 위해 사용되는 기법이다. 악성코드에서는 문자열, Import 정보, 실제 악성 행위가 구현된 코드를 은닉하여 정적 분석을 어렵게 만드는 목적으로도 사용된다.

본 포스팅에서는 PECompact 3.0.2로 패킹된 악성코드를 대상으로 패커의 실행 흐름을 분석하고, 메모리상에 복원되는 원본 코드와 Import 정보를 확인한다.

## 2. 패킹 여부 확인

Detect It Easy(DIE)를 이용하여 대상 바이너리의 기본 정보를 확인하였다.

![Detect It Easy의 PECompact 식별 결과](/posts/pecompact-3-0-2-manual-unpacking/image.png)

해당 바이너리는 PECompact 3.0.2로 패킹된 32비트 Windows 실행 파일이다.

패킹된 바이너리는 실행 시 원본 프로그램의 코드가 아닌 패커의 Loader 코드가 먼저 실행된다. Loader는 압축된 코드와 데이터를 메모리상에 복원하고, 프로그램 실행에 필요한 Import 정보를 처리한 후 원본 프로그램으로 제어권을 전달한다.

![패킹된 실행 파일의 구조와 실행 흐름](/posts/pecompact-3-0-2-manual-unpacking/image-1.png)

그림 출처 · [snova84의 네이버 블로그](https://m.blog.naver.com/snova84/223669393425)

따라서 패킹된 상태에서 확인되는 Entry Point와 원본 프로그램의 실행 시작 지점인 OEP(Original Entry Point)를 구분할 필요가 있다.

## 3. PECompact Loader 분석

### 3.1. Entry Point 및 SEH 등록

x32dbg를 이용하여 대상 바이너리의 Entry Point를 확인하였다.

![x32dbg에서 확인한 진입점의 SEH 등록 코드](/posts/pecompact-3-0-2-manual-unpacking/image-2.png)

Entry Point인 `0x00401000`에서는 다음과 같은 코드가 확인된다.

```asm
mov eax, 00425988h
push eax
push dword ptr fs:[0]
mov dword ptr fs:[0], esp
xor eax, eax
mov dword ptr ds:[eax], ecx
```

해당 코드에서는 `FS:[0]`에 접근하여 새로운 SEH(Structured Exception Handling) 레코드를 등록한다. 그리고 이후 EAX를 0으로 초기화하고 해당 주소에 데이터를 쓰는 명령어가 실행된다. 이는 Access Violation(0xC0000005) 예외를 발생시키는 연산이다.

SEH는 Windows의 구조적 예외 처리 메커니즘이다. 디버깅 중에는 디버거가 예외를 먼저 통지받는다. 이 예외를 프로그램에 전달하면 Windows가 등록된 핸들러를 호출하므로, 의도적으로 예외를 일으킨 로더의 다음 동작을 관찰할 수 있다.

32비트 x86에서 SEH 레코드는 연결 리스트를 이룬다. 현재 핸들러가 예외 처리기 검색을 계속하도록 반환하면 다음 레코드의 핸들러로 넘어간다.

32비트 Windows 환경에서 FS 세그먼트 레지스터는 TEB(Thread Environment Block)에 접근하는 데 사용되며, `FS:[0]`은 현재 스레드의 Exception Registration Record를 가리킨다.

Exception Registration Record는 다음과 같은 구조를 가진다.

```c
typedef struct _EXCEPTION_REGISTRATION_RECORD {
    struct _EXCEPTION_REGISTRATION_RECORD *Next;
    PEXCEPTION_ROUTINE Handler;
} EXCEPTION_REGISTRATION_RECORD;
```

Next는 이전 Exception Registration Record의 주소를, Handler는 예외 발생 시 호출될 예외 처리 함수의 주소를 나타낸다.

Entry Point의 코드에서는 기존 SEH 레코드와 새로운 Handler 주소를 스택에 저장하고, `FS:[0]`을 현재 ESP로 변경한다.

![SEH 체인의 첫 레코드에 등록된 핸들러](/posts/pecompact-3-0-2-manual-unpacking/image-3.png)

SEH 체인을 확인한 결과, `0x00425988`이 새롭게 Exception Handler로 등록되어 있음을 확인하였다.

조사해보니 PECompact는 이와 같이 의도적으로 예외를 발생시키고 등록된 Exception Handler를 통해 제어 흐름을 전환하는 방식을 사용한다.

일반적인 JMP 또는 CALL 명령어를 통한 분기와 달리 운영체제의 예외 처리 메커니즘을 이용하므로, 정적 분석만으로는 실행 흐름을 파악하기 어렵다. 따라서 동적분석을 통해 동작을 분석해야 한다.

### 3.2. Exception Handler 및 Self-Modifying Code

등록된 Exception Handler에 중단점을 걸고 코드를 확인하였다.

![예외 처리기 0x00425988의 디스어셈블리](/posts/pecompact-3-0-2-manual-unpacking/image-4.png)

이때 함수 인자를 보면 다음과 같이 구성되어 있다.

![예외 처리기 호출 시 스택에 전달된 네 인자](/posts/pecompact-3-0-2-manual-unpacking/handler-arguments.png)

SEH의 예외 처리기 함수 정의는 다음과 같다.

```c
EXCEPTION_DISPOSITION _except_handler(
    EXCEPTION_RECORD *pRecord,
    EXCEPTION_REGISTRATION_RECORD *pFrame,
    CONTEXT *pContext,
    PVOID pDispatcherContext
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

![예외 코드와 예외 발생 주소가 저장된 EXCEPTION_RECORD](/posts/pecompact-3-0-2-manual-unpacking/exception-record.png)

따라서 위 코드는 EXCEPTION_RECORD의 ExceptionAddress 필드를 참조하여 예외가 발생한 명령어의 주소를 획득하는 것으로 해석할 수 있다.

Handler 내부에서는 전달받은 예외 정보에 접근하는 코드가 확인된다.

```asm
mov edx, dword ptr ss:[esp+4]    ; 첫 번째 인자 [esp+4]의 값은 0x001AFAB8
mov edx, dword ptr ds:[edx+C]    ; [0x001AFAC4]에서 ExceptionAddress를 읽는다
```

이후 Handler에서는 해당 메모리 영역의 내용을 변경하는 코드가 확인된다. 즉 self-modifying 코드이다.

```asm
mov byte ptr ds:[edx], E9
```

`0xE9`는 32비트 상대 변위를 사용하는 `jmp`의 opcode다. 아래 두 캡처에서 `0x00401016`의 첫 바이트가 `89`에서 `E9`로 바뀐다. 핸들러는 이어지는 4바이트에 분기 대상까지의 상대 변위를 기록한다.

![수정 전 0x00401016의 기계어 바이트](/posts/pecompact-3-0-2-manual-unpacking/before-patch.png)

![첫 바이트가 E9로 바뀐 0x00401016](/posts/pecompact-3-0-2-manual-unpacking/after-opcode-write.png)

Self-Modifying Code가 적용된 경우 디스크상에 존재하는 명령어와 실제 메모리상에서 실행되는 명령어가 달라지므로, 동적 분석과정에서 변화되는 코드들을 계속 관찰해야한다.

![상대 변위까지 기록된 뒤의 JMP 명령어](/posts/pecompact-3-0-2-manual-unpacking/patched-jump.png)

disassembler 화면에서 따라가보니, 기존에 `mov dword ptr ds:[eax], ecx`로 예외를 발생시키던 코드가 `jmp 0x004259AB`로 바뀐 것을 확인할 수 있었다.

PECompact 패커는 SEH를 이용해 프로그램의 실행 흐름을 제어한다. 먼저 특정 함수를 예외 처리 핸들러로 등록한 뒤, 의도적으로 Access Violation을 발생시켜 해당 핸들러로 제어권을 전달한다.

예외 처리 핸들러는 Self-Modifying Code 기법으로 기존 명령어를 `JMP 0x004259AB`로 변경한다. 핸들러는 `xor eax, eax`와 `ret`으로 `ExceptionContinueExecution`(0)을 반환한다. 이 실행에서 저장된 컨텍스트의 EIP는 `0x00401016`을 가리키므로, 실행을 재개하면 CPU가 그 자리에 새로 기록된 `jmp`를 실행한다.

### 3.3. Loader Decoder 동작 분석

![Loader Decoder의 VirtualAlloc 호출부](/posts/pecompact-3-0-2-manual-unpacking/decoder-allocation.png)

해당 영역에서는 VirtualAlloc API를 호출하는 코드가 확인된다.

`VirtualAlloc`은 `dwSize`로 지정한 크기의 가상 메모리를 할당한다. 함수 원형은 다음과 같다.

```c
LPVOID VirtualAlloc(
    LPVOID lpAddress,
    SIZE_T dwSize,
    DWORD flAllocationType,
    DWORD flProtect
);
```

공간을 할당한 이후에는, 압축되어있던 loader를 할당된 공간에 풀어 저장하는 흐름이 이어진다.

![바이트를 읽고 쓰는 압축 해제 루틴의 분기](/posts/pecompact-3-0-2-manual-unpacking/loader-decompression.png)

루틴 내부에서는 `0x0042593A`를 여러 차례 호출하고, `jae`와 `jne` 등 조건 분기로 앞선 명령을 반복한다. `lodsb`는 ESI가 가리키는 주소에서 한 바이트를 AL로 읽고, `stosb`는 AL의 값을 EDI가 가리키는 주소에 쓴다.

이때 EDI는 앞서 할당한 버퍼를 가리킨다. 입력을 읽으면서 해당 버퍼에 결과를 쓰고 이후 로더가 그곳의 코드를 실행하는 흐름으로 보아, `0x004258C8`에서 관찰한 루틴은 로더의 압축을 푸는 것으로 추정된다.

x32dbg에서 Ctrl+F9로 루틴의 반환 지점까지 진행하자, 비어 있던 버퍼가 아래와 같이 채워졌다.

![압축 해제 후 로더 코드가 채워진 메모리](/posts/pecompact-3-0-2-manual-unpacking/decoded-loader.png)

### 3.4. Primary loader 동작 분석

Loader Decoder는 압축을 푼 뒤 `0x00425A26`의 `call edi`로 새 메모리 영역의 Primary Loader를 호출한다. 여기서부터 원본 프로그램의 코드와 데이터를 복원한다.

![복원된 로더를 호출하는 call edi](/posts/pecompact-3-0-2-manual-unpacking/primary-loader-call.png)

loader의 동작은 크게 압축 해제, IAT 복구 과정으로 진행된다.

![Primary Loader의 압축 해제 및 Import 처리 호출부](/posts/pecompact-3-0-2-manual-unpacking/primary-loader-routines.png)

압축 해제 루틴이 실행된 이후, 문자열을 검색해보면 다음과 같이 복원되어 있는 것을 확인할 수 있다.

![압축 해제 후 나타난 SeDebugPrivilege와 파일 경로 문자열](/posts/pecompact-3-0-2-manual-unpacking/restored-strings.png)

Import 주소를 채우는 루틴에서는 `GetProcAddress`를 호출한다. 아래 캡처에서 EAX에는 `Process32First`의 주소가 들어 있다. 이어지는 `mov [esi], eax`와 `mov [edx], eax`가 이 주소를 메모리에 기록한다.

![GetProcAddress 반환값을 메모리에 기록하는 명령어](/posts/pecompact-3-0-2-manual-unpacking/import-resolution.png)

![함수 주소가 기록된 IAT의 메모리 바이트](/posts/pecompact-3-0-2-manual-unpacking/iat-entries.png)

## 4. 원본 코드 복원 확인

![복원된 코드가 참조하는 HTTP 헤더와 도메인 문자열](/posts/pecompact-3-0-2-manual-unpacking/program-strings.png)

loader 실행 이후, 문자열들이 복원된 것을 확인할 수 있다.

![로더가 복귀한 뒤 레지스터를 복원하고 jmp eax로 분기하는 코드](/posts/pecompact-3-0-2-manual-unpacking/loader-handoff.png)

Primary Loader가 반환하면 실행 흐름은 Loader Decoder의 `call edi` 다음 명령으로 돌아온다. 아래쪽을 보면 `mov eax, esi`로 분기할 주소를 보관하고, 스택에서 레지스터를 복원한 뒤 `0x00425A4A`의 `jmp eax`로 원본 프로그램에 제어권을 넘긴다.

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

![Scylla가 덤프 대상에서 식별한 DLL과 Import 항목](/posts/pecompact-3-0-2-manual-unpacking/scylla-imports.png)

Scylla 화면에서 OEP는 `0x004098E0`, IAT 시작 주소는 `0x0040E000`이다. 로그에는 유효한 API 96개와 누락된 API 0개가 표시된다.

## 6. IDA로 열어보기

![IDA에서 확인한 덤프 파일의 함수 목록과 디스어셈블리](/posts/pecompact-3-0-2-manual-unpacking/ida-dump.png)

덤프 파일을 IDA로 열어 함수 목록과 디스어셈블리를 확인했다. 캡처에서 `sub_409A90`은 스택으로 전달된 값을 전역 변수에 저장하고 반환한다. 이처럼 복원된 파일에서 개별 함수의 동작을 따라갈 수 있다.

## 참조

[https://ggn0.tistory.com/101](https://ggn0.tistory.com/101)

[https://nopsled.tistory.com/87](https://nopsled.tistory.com/87)

[https://m.blog.naver.com/snova84/223669393425](https://m.blog.naver.com/snova84/223669393425)

[Bitsum · PECompact 로더 기술 문서](https://bitsum.com/pec2av.htm)

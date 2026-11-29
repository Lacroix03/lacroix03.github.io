---
title: "PECompact 3.0.2 Manual Unpacking"
published: 2024-11-03
tags: ["PECompact", "Malware Analysis", "Reverse Engineering"]
category: "Malware Analysis"
lang: "ko"
urlSlug: "pecompact-3-0-2-manual-unpacking"
translationKey: "pecompact-3-0-2-manual-unpacking"
---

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


따라서 패킹된 상태에서 확인되는 Entry Point와 원본 프로그램의 실행 시작 지점인 OEP(Original Entry Point)를 구분할 필요가 있다.

## 3. PECompact Loader 분석

### 3.1. Entry Point 및 SEH 등록

x32dbg를 이용하여 대상 바이너리의 Entry Point를 확인하였다.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/image-2.png)

Entry Point인 `0x00401000`에서는 다음과 같은 코드가 확인된다.

```
mov eax, 00425988h
push eax
push dword ptr fs:[0]
mov dword ptr fs:[0], esp
xor eax, eax
mov dword ptr ds:[eax], ecx
```

해당 코드에서는 `FS:[0]`에 접근하여 새로운 SEH(Structured Exception Handling) 레코드를 등록한다.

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

SEH 체인을 확인한 결과, 분석 대상 모듈에 속하는 `0x00425988`이 Exception Handler로 등록되어 있음을 확인하였다.

이후 EAX를 0으로 초기화하고 해당 주소에 데이터를 쓰는 명령어가 실행된다. 이는 일반적인 Windows 환경에서 Access Violation(0xC0000005)을 발생시키는 연산이다.

조사해보니 PECompact는 이와 같이 의도적으로 예외를 발생시키고 등록된 Exception Handler를 통해 제어 흐름을 전환하는 방식을 사용한다.

일반적인 JMP 또는 CALL 명령어를 통한 분기와 달리 운영체제의 예외 처리 메커니즘을 이용하므로, 정적 분석만으로는 실행 흐름을 파악하기 어렵다.

### 3.2. Exception Handler 및 Self-Modifying Code

등록된 Exception Handler의 코드를 확인하였다.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/image-4.png)

해당 Handler는 일반적인 코드 섹션이 아닌 `.rsrc` 영역에 위치한다.

Handler 내부에서는 전달받은 예외 정보에 접근하는 코드가 확인된다.

```
mov edx, dword ptr ss:[esp+4]
mov edx, dword ptr ds:[edx+C]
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

따라서 위 코드는 EXCEPTION_RECORD의 ExceptionAddress 필드를 참조하여 예외가 발생한 명령어의 주소를 획득하는 것으로 해석할 수 있다.

이후 Handler에서는 해당 메모리 영역의 내용을 변경하는 코드가 확인된다.

이는 실행 중 자신의 명령어를 수정하는 Self-Modifying Code에 해당한다.

Self-Modifying Code가 적용된 경우 디스크상에 존재하는 명령어와 실제 메모리상에서 실행되는 명령어가 달라질 수 있다. 따라서 초기 정적 분석 결과만으로 전체 실행 흐름을 설명하기 어렵다.

본 바이너리에서는 SEH 기반 제어 흐름 전환과 Self-Modifying Code가 결합되어 사용되고 있음을 확인하였다.

### 3.3. Loader의 메모리 할당

이후 실행 흐름은 기존 PE 이미지 내부가 아닌 `0x0069xxxx` 영역으로 이동한다.

**[Figure 5. Loader의 VirtualAlloc 호출]**

해당 영역에서는 VirtualAlloc API를 호출하는 코드가 확인된다.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/image-5.png)

VirtualAlloc의 함수 원형은 다음과 같다.

```
LPVOID VirtualAlloc(
    LPVOID lpAddress,
    SIZE_T dwSize,
    DWORD flAllocationType,
    DWORD flProtect
);
```

호출 인자를 분석한 결과 다음과 같은 값을 확인하였다.

| Parameter | Value |
| --- | --- |
| lpAddress | NULL |
| dwSize | 레지스터를 통해 전달 |
| flAllocationType | MEM_COMMIT (0x1000) |
| flProtect | PAGE_READWRITE (0x04) |

할당된 메모리의 주소는 반환값을 통해 획득되며, 이후 Loader 내부의 데이터 영역에 저장된다.

해당 메모리는 읽기 및 쓰기가 가능한 영역으로, Loader가 데이터를 처리하기 위한 버퍼로 사용될 가능성이 있다.

### 3.4. Import Resolution

![image.png](/posts/pecompact-3-0-2-manual-unpacking/image-6.png)

실행 중 EAX 레지스터에 `shlwapi.dll`의 PathFileExistsA 함수 주소가 저장되는 것을 확인하였다.

이후 계속 실행해보니, shlwapi.dll 뿐만 아니라 다른 dll들의 api 함수들이 eax 저장되는 것을 확인했다. IAT 복구 과정인 것을 추측할 수 있다.

## 4. 원본 코드 복원 확인

![image.png](/posts/pecompact-3-0-2-manual-unpacking/image-7.png)

Loader의 후반부에서는 여러 레지스터를 스택으로부터 복원한 후 간접 점프를 수행하는 코드가 확인된다.

이는 Loader가 사용한 CPU 상태를 정리하고 다른 코드 영역으로 제어권을 전달하는 과정으로 추정된다.

해당 시점에서는 원본 프로그램 코드가 복원되었다는 근거를 확보하였으나, 정확한 OEP 주소는 별도로 검증할 필요가 있다.

## 5. 메모리 덤프 및 Import 정보 재구성

프로세스 메모리상에 복원된 원본 프로그램은 디스크에 존재하는 패킹된 바이너리와 다른 형태를 가진다.

Scylla는 이러한 메모리상의 PE 이미지를 추출하고 Import 정보를 재구성하는 기능을 제공한다.

**[Figure 10. Scylla 실행 화면]**

Dump와 Fix Dump는 각각 다음과 같은 역할을 수행한다.

| 기능 | 설명 |
| --- | --- |
| Dump | 프로세스 메모리에 존재하는 PE 이미지를 파일로 추출 |
| Fix Dump | 추출된 PE 파일의 Import 관련 구조를 재구성 |

프로세스 메모리상의 IAT에는 실행 과정에서 해석된 API의 실제 가상 주소가 저장될 수 있다.

그러나 이러한 주소는 ASLR 및 DLL 로드 위치의 영향을 받으므로 고정된 값이 아니다. 또한 패킹 과정에서 원본 Import Directory가 손실되거나 변형될 수 있다.

Import 정보의 재구성은 이러한 메모리 주소에 대응하는 DLL과 함수 정보를 PE 구조에 반영하기 위한 과정이다.

![image.png](/posts/pecompact-3-0-2-manual-unpacking/image-8.png)

메모리 덤프와 Import 재구성 결과는 PE 구조 및 API 참조 정보를 검토하여 검증해야 한다.

## 6. IDA를 이용한 정적 분석

![image.png](/posts/pecompact-3-0-2-manual-unpacking/image-9.png)

IDA로 열어 확인해보니 정상적으로 디컴파일된다. 원본 코드가 복원된 바이너리에서는 프로그램의 실제 기능에 대한 분석이 가능해진다.


## 참조

https://ggn0.tistory.com/101

https://nopsled.tistory.com/87

[https://m.blog.naver.com/snova84/223669393425](https://m.blog.naver.com/snova84/223669393425)
---
title: "Windows 파밍 악성코드 분석"
published: 2024-11-17
tags: ["Malware Analysis", "Pharming", "Windows", "PECompact"]
category: "Malware Analysis"
lang: "ko"
urlSlug: "windows-pharming"
translationKey: "windows-pharming"
---

## 개요

이 표본은 외부 페이지 한 곳에서 읽은 값으로 국내 은행·포털 도메인 70개의 주소 매핑을 바꾸는 Windows 파밍 악성코드다. 본체의 HTTP 요청, 응답에서 값을 잘라 내는 코드, 그 값을 각 도메인 앞에 붙여 `hosts`와 `hosts.ics`에 쓰는 코드가 이어진다. 사용자가 특정 페이지를 열었을 때 추가 실행 파일을 내려받는 기능도 있다. 실제로 은행 접속이 어디로 연결됐는지, 어떤 추가 파일이 배포됐는지는 당시 응답이 없어 확인할 수 없었다.

## 정적 분석

원본을 Exeinfo PE로 열면 서명이 `PEcompact v.3.02.2`로 표시된다. 디스크 파일 크기는 `0x6800`(26,624바이트)이고 진입점 RVA는 `0x1000`이다. 

PECompact 패킹을 언패킹하는 방법은 이전 포스팅에서 다루었으므로 생략하겠다. 

![image.png](/posts/windows-pharming/image.png)

time stamp 는 2014/04/18 UTC로 나온다.

![image.png](/posts/windows-pharming/image-1.png)

## 동작 상세 분석

### 파일 크기 검사와 중복 실행 제어

본체가 초반에 호출하는 `0x4011C7`은 자기 실행 파일을 열어 파일 크기를 1,024로 나누고 그 몫을 28과 비교한다. 덤프 크기는 시스템 중단을 시도하는 분기의 조건을 만족한다. 이 분기에서 `SeShutdownPrivilege` 활성화를 요청하고 `NtRaiseHardError`를 호출한다. 

뮤텍스 명은 “**otwycgcgkoswaeimquycgk49**“으로 생성하고 있다.

![image.png](/posts/windows-pharming/image-2.png)

이어서 `0x40160A`는 `GetCurrentProcessId`로 구한 자신의 PID를 `OpenProcess`에 전달한다. `0x1F0FFF`는 프로세스의 모든 권한을 요청하는 `PROCESS_ALL_ACCESS` 상수의 16진수 값이다.

![image.png](/posts/windows-pharming/image-3.png)

다음으로 `LookupPrivilegeValueA`를 호출해 `SeDebugPrivilege`의 식별값(LUID)을 구한다. 이 값은 이어지는 토큰 특권 변경 요청에 쓰인다.

![image.png](/posts/windows-pharming/image-4.png)

`AdjustTokenPrivileges`에는 대상 토큰 핸들과 변경할 특권 상태가 전달된다. 이 API가 특권을 활성화하려면 해당 특권이 이미 토큰에 있어야 한다. 캡처에서 확인되는 범위는 활성화 요청까지다. 

![image.png](/posts/windows-pharming/image-5.png)

### 3. 자기 복사와 자동 실행 등록

설치 함수 `0x401966`은 현재 실행 파일의 이름을 유지한 채 `%CommonProgramFiles%` 아래에 대상 경로를 만든다. 현재 경로와 대상 경로가 다르면 복사를 시도한다. 같은 함수가 `C:\koreaautoup.bmp`에 쓰는 데이터는 실행 파일명의 문자열이다. 원본을 분석하던 환경에서는 실제로 `%LOCALAPPDATA%\VirtualStore\koreaautoup.bmp`가 발견됐다. 이를 메모장으로 열자 분석 시 사용한 원본 파일명인 64자리 해시와 `.exe`가 보였다.

![image.png](/posts/windows-pharming/image-6.png)

아래 코드에서 `SafeFileCopy`의 첫 인자 `TrimmedModuleFilePath`는 복사 원본이고, `v24`는 설치 경로다. 바로 다음 줄의 `Delete_file`에는 `TrimmedModuleFilePath`가 전달된다. 

![image.png](/posts/windows-pharming/image-7.png)

### 4. Qzone 응답을 이용한 국내 은행·포털 주소 변조

`0x4026D8`은 Internet Explorer의 실행 경로 뒤에 `hxxp://kt[.]tobeuapk[.]com/lude.html`을 붙여 숨김 창으로 브라우저를 시작하려 한다. `hxxp://user[.]qzone[.]qq[.]com/1055869208`은 악성코드 본체가 직접 읽어 설정값을 가져오는 주소다.

인코딩된 Qzone URL을 복원해 `sub_40287F`로 넘긴다. 하위 루틴은 HTTP 응답에서 첫 번째 `#`과 그다음 `#` 사이의 문자열을 추출한다. 이 함수의 반환값은 `v1`에 들어간다. 

기존 전역 값을 해제하고 `dword_41036E = v1`로 교체한 뒤 `sub_405CB6`를 호출하는 순서를 볼 수 있다. 캡처의 초록색 주석에는 계정 번호 일부만 적혀 있으며, 덤프에서 복원한 전체 번호는 `1055869208`이다.

![image.png](/posts/windows-pharming/image-8.png)

`sub_405CB6`는 `0x40F714`의 도메인 70개를 순회하면서 각 줄을 **응답에서 추출한 값, 공백, 도메인명** 순서로 조립한다. 목록에는 `www.wooribank.com`, `banking.shinhan.com`, `www.naver.com`과 함께 `www.woridank.com`처럼 철자가 변형된 이름도 있다.

![image.png](/posts/windows-pharming/image-9.png)

### 5. IE 화면 감시와 추가 파일 다운로드

약 6분 주기의 타이머를 등록한 뒤 메시지 루프에 들어간다. 아래 그림의 `GetMessageA(v39, 0, 0, 0)`는 현재 스레드의 메시지를 기다려 `v39`가 가리키는 `MSG` 구조체에 담는다. 감시 대상 조회는 각 타이머의 콜백이 맡는다. 약 6분 간격의 콜백은 Qzone 조회 함수 `0x4027EE`를 다시 호출한다.

![image.png](/posts/windows-pharming/image-10.png)

1초 콜백이 호출하는 `sub_40647E`는 `AYAgent.aye`라는 이름의 프로세스를 찾는다. 이는 이스트소프트의 백신 프로세스이다. PID를 얻으면 해당 PID의 보이는 창을 찾아 숨기려 한다. 

 `DnsFlushResolverCache` 호출은 해당 조건문 바깥에 있다. 따라서 대상 프로세스를 찾지 못해도 시스템의 DNS 확인자 캐시를 비우는 호출로 이어진다. 앞 절의 `hosts` 쓰기와 함께 보면 기존 이름 해석 결과를 캐시에서 제거하려는 동작으로 해석할 수 있다.

![image.png](/posts/windows-pharming/image-11.png)

## 침해지표

| 유형 | 값 | 의미와 근거 |
| --- | --- | --- |
| 원본 SHA-256 | `8d5517a92aa61091a4066a8e718329900ade059536162d0aa3b397188aa55c9f` | PECompact로 패킹된 배포 표본. 원본 분석 기록 및 동일 해시 공개 실행 |
| 뮤텍스 | `otwycgcgkoswaeimquycgk49` | 정적 코드와 원본 디버거의 호출 인자에서 일치 |
| 파일명 표식 | `C:\koreaautoup.bmp` · `%LOCALAPPDATA%\VirtualStore\koreaautoup.bmp` | 앞은 코드의 쓰기 대상, 뒤는 원본 분석 환경에서 확인한 위치 |
| 설치 대상 | `%CommonProgramFiles%\<실행 파일명>` | 자기 복사 경로. 끝 이름은 실행 파일명에 따라 달라짐 |
| 자동 실행 | `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`의 `koreaautoup` | 복사 대상 전체 경로를 등록 |

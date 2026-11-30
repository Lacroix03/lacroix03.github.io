---
title: "GandCrab v5.0 랜섬웨어 분석"
published: 2024-12-08
updated: 2026-11-30
lang: ko
category: Malware Analysis
tags: [GandCrab, Ransomware]
urlSlug: gandcrab-v5
translationKey: gandcrab-v5
---

## GandCrab 5.0

GandCrab 5.0을 실행시키면 `ENCRYPTED BY GANDCRAB 5.0`이라는 문구와 `HLJYH-DECRYPT.html`이라는 랜섬노트가 나타난다.

Gandcrab은 2018년 초부터 2019년 중반까지 전 세계적으로 확산된 서비스형 랜섬웨어(RaaS, Ransomware-as-a-Service)이다.

![실습 PC의 바뀐 바탕화면 전체](/assets/images/malware-analysis/gandcrab/64.png)


## 정적 분석

Detect It Easy로 확인해보면 파일 형식은 PE32, 아키텍처는 I386, 컴파일러는 Visual Studio 2013의 Microsoft Visual C/C++ 18.00.21005로 나타내고 있다.

![Detect It Easy에서 확인한 GandCrab 표본의 PE 형식과 컴파일러 정보](/assets/images/malware-analysis/gandcrab/detect-it-easy.png)

`TimeDateStamp` 는 UTC 기준 2018년 9월 24일 07:47:02다.

![PE 파일 헤더에 표시된 아키텍처, 섹션 수와 타임스탬프](/assets/images/malware-analysis/gandcrab/01.png)


## 상세 동작 분석

### 중복 실행 확인과 키보드 레이아웃 검사

먼저 중복실행을 방지하기 위해, `OpenMutexW`로 뮤텍스가 이미 존재하는지 확인한다. 키보드 설정도 읽는다. 

뮤텍스 이름은 `Global\XlAKFoxSKGOfSGOoSFOOFNOLPE`다.

![OpenMutexW와 고정 Global 뮤텍스 이름](/assets/images/malware-analysis/gandcrab/06.png)

그리고 `HKCU\Keyboard Layout\Preload`의 `1`번 값을 읽는데, `00000412`는 현재 PC가 한국어 키보드 레이아웃 설정이라는 것이다. 

![Keyboard Layout의 Preload 키와 첫 번째 값](/assets/images/malware-analysis/gandcrab/07.png)

`00000419`는 러시아어 키보드 레이아웃 설정이다. 만약 키보드 레이아웃 설정이 러시아어이면, 본격적인 악성행위 이전에 프로세스를 종료한다. 
즉, 키보드 설정을 불러와 비교한다는 것은, 감염된 PC 사용자가 어떤 언어를 사용하는지 확인하여 타겟이 아니면 실행시키지 않는 타겟 선별 과정인 것으로 볼 수 있다.

![lstrcmpiW에 전달된 두 레이아웃 식별자](/assets/images/malware-analysis/gandcrab/11.png)


### 킬스위치와 PC별 `.lock` 이름

앞서 본 고정 뮤텍스 외에도, 이 표본은 PC에 따라 이름이 달라지는 뮤텍스를 만든다. 디버거에서 `GetVolumeInformationW`의 대상은 `C:\`이고, 이어지는 문자열 처리 코드에는 볼륨에서 얻은 값과 `ahnlab`이 들어간 서식 문자열이 보인다.

![C 드라이브의 볼륨 정보를 조회하는 호출](/assets/images/malware-analysis/gandcrab/15.png)

![볼륨에서 얻은 값과 ahnlab 문자열을 사용하는 wsprintfW 호출](/assets/images/malware-analysis/gandcrab/14.png)

처리가 끝난 뒤 `CreateMutexW`에 전달된 이름은 `Global\8A5BADBEE36955079582.lock`이다. 여기서 `.lock`은 커널 객체 이름의 일부다. 별도의 파일 호출에서는 `CreateFileW`의 인수로 `C:\c6d77140c6d776a770.lock`이 관찰된다. 두 값은 접미사가 같아도 객체 종류와 실제 이름이 다르다.

![CreateMutexW에 전달된 전역 뮤텍스 이름](/assets/images/malware-analysis/gandcrab/17.png)

![CreateFileW에 전달된 C 드라이브의 lock 파일 경로](/assets/images/malware-analysis/gandcrab/54.png)

* 킬스위치란?
킬스위치는 암호화 전에 특정 파일이나 뮤텍스가 이미 존재하는지 검사해 동작을 중단하는 조건이다. 안랩은 GandCrab 4.x에서 이런 조건을 이용한 암호화 차단을 확인했다.[안랩 ASEC의 킬스위치 분석](https://asec.ahnlab.com/en/16622/)

### 실행 중인 프로그램 종료 후 PC 정보 수집

`Process32FirstW`로 첫 항목을 읽은 뒤 `Process32NextW`로 다음 프로세스를 확인한다.

![Process32FirstW와 Process32NextW](/assets/images/malware-analysis/gandcrab/05.png)


![종료 대상과 비교하는 프로그램 이름 목록](/assets/images/malware-analysis/gandcrab/04.png)

그리고 대상 프로세스의 핸들을 얻으면 `TerminateProcess`에 전달하고 `CloseHandle`로 닫는다.

![OpenProcess에서 TerminateProcess로 이어지는 호출](/assets/images/malware-analysis/gandcrab/03.png)

이후 PC의 계정, 컴퓨터 이름, 작업 그룹, 언어, 운영체제와 보안 제품 정보 수집한다.

![필드명과 실습 PC에서 읽은 값](/assets/images/malware-analysis/gandcrab/23.png)

`pc_group`에는 `WORKGROUP`, `pc_lang`에는 `ko-KR`, `os_bit`에는 `x64`가 들어간다. 그리고 보안 프로그램 정보를 담는 `av`에는 `MsMpEng.exe`가 들어 있다.

![메모리 덤프의 pc_user와 pc_name 사이 구분자](/assets/images/malware-analysis/gandcrab/29.png)

수집한 정보들을 heap 메모리에 `pc_user=…&pc_name=…`처럼 필드와 값으로 연결해 넣는다.

### 랜덤 확장자와 레지스트리 설정

확장자는 매 실행마다 달라지는 랜덤한 5자리 값이다. 레지스트리 편집기에서 `ext` 값을 열면 마침표와 영문자 사이마다 `00`이 보인다. 이 값을 UTF-16LE로 읽으면 바탕화면의 `HLJYH`가 어디서 왔는지 알 수 있다.
![ex_data의 ext 값에 저장된 이진 데이터](/assets/images/malware-analysis/gandcrab/46.png)


코드를 보면 RSA 암호키를 생성하고 있는데, 키 데이터는 `HKCU\Software\keys_data\data`에 있다.
`CryptGenKey` 뒤에 키를 내보내는 `CryptExportKey` 호출이 나온다. `6`과 `7`은 각각 공개키와 개인키를 가리키는 값이다.

![CryptGenKey와 CryptExportKey 호출](/assets/images/malware-analysis/gandcrab/45.png)


![public 값의 RSA1 표식과 뒤쪽 비트 길이](/assets/images/malware-analysis/gandcrab/44.png)


### 파일을 순회하며 암호화

파일 본문은 Salsa20/20으로 암호화하고, 파일마다 준비한 32바이트 키와 8바이트 nonce 등 키 자료를 사용한다.

* Salsa20/20 암호화란?
고속의 대칭키 스트림 암호로, 암호화 과정에서 내부 연산을 20라운드(Round) 동안 반복 수행한다.

`ReadFile`이 성공하고 실제 읽은 길이인 `NumberOfBytesRead`가 0보다 크면, 그 길이와 입력 버퍼를 `sub_40725A`에 전달한다. 이 함수는 Salsa20/20의 이중 라운드를 10회 수행해 64바이트 단위의 키스트림을 만들고, 읽은 데이터와 XOR한 결과를 출력 버퍼에 담는다. 

![파일 읽기, 본문 변환, 파일 위치 복원과 0x21C바이트 기록이 이어지는 루프](/assets/images/malware-analysis/gandcrab/55.png)

읽기가 끝나면 파일 포인터는 읽은 구간의 끝에 있다. 코드는 `SetFilePointerEx`로 현재 위치에서 읽은 길이만큼 되돌아간 뒤, 같은 파일 핸들로 `WriteFile`을 호출한다. 
이때, 쓰기 길이가 원래 읽은 길이와 같으므로 해당 구간의 평문이 같은 크기의 암호문으로 바뀐다. 첫 쓰기가 실패하면 캡처에 보이는 재시도 경로에서는 100밀리초를 기다렸다가 다시 쓴다.

파일을 고르는 과정에는 이름과 디렉터리를 비교하는 코드도 있다. 다른 디버거 화면에는 새 확장자를 붙인 경로가 이미 완성돼 있다. 이 화면에서 확인할 수 있는 것은 생성된 이름까지다.

![파일 이름 비교에 쓰이는 문자열](/assets/images/malware-analysis/gandcrab/51.png)


### 숨겨진 호스트 목록과 실제 HTTP 요청

먼저 실행 파일에 인코딩해 둔 버퍼를 바이트마다 `0x05`와 XOR하면 세미콜론으로 구분된 호스트 목록이 나타난다.

![호스트 목록 버퍼에 XOR 연산을 적용하는 반복문](/assets/images/malware-analysis/gandcrab/36.png)

![세미콜론으로 구분된 호스트 이름](/assets/images/malware-analysis/gandcrab/38.png)

첫 디렉터리 후보에는 `includes`, `wp-content`가 있고, 그다음에는 `imgs`, `images`처럼 이미지 디렉터리로 보이는 이름이 온다. 파일명 자리에는 짧은 문자열 조각을 조합하여 이어 붙이고, 끝에는 `gif`, `jpg` 같은 확장자를 붙인다.

![파일명 조합에 사용되는 두 글자 문자열 목록](/assets/images/malware-analysis/gandcrab/33.png)

![디버거 메모리에 조합된 호스트와 GIF 경로](/assets/images/malware-analysis/gandcrab/31.png)

요청 코드에서는 `HttpOpenRequestW`에 `POST`를 전달하고 `HttpSendRequestW`를 호출한다.

![HttpOpenRequestW에 전달되는 메서드와 HttpSendRequestW](/assets/images/malware-analysis/gandcrab/40.png)

실습의 Wireshark 캡처에는 다른 호스트로 향하는 `GET /` 요청이 남았다. 요청 메서드와 경로가 모두 달라서 이 패킷을 위 GIF 경로의 전송 기록으로 연결할 수는 없다.

![Wireshark의 요청 줄과 Host 헤더](/assets/images/malware-analysis/gandcrab/39.png)


### 랜섬노트와 바탕화면에 남은 다섯 글자

랜섬노트 생성 코드는 확장자를 대문자로 써서 `-DECRYPT.html` 앞에 붙인다. 

![랜섬노트 파일명 구성과 CreateFileW·WriteFile](/assets/images/malware-analysis/gandcrab/58.png)

`%s\%s-DECRYPT.html` 형식으로 경로를 준비한 뒤 `CreateFileW`와 `WriteFile`로 랜섬노트를 기록한다.

![CreateFileW 파일명 인수의 HLJYH-DECRYPT.html](/assets/images/malware-analysis/gandcrab/59.png)

파일 생성 함수에 전달된 경로는 `C:\HLJYH-DECRYPT.html`이다. 앞 다섯 글자가 `ext` 값에서 가져온다.

![한국어 랜섬노트의 버전과 확장자](/assets/images/malware-analysis/gandcrab/65.png)

바탕화면도 따로 준비한다. 임시 폴더에 쓸 BMP 파일을 열고 `SystemParametersInfoW`로 배경을 변경한다.

![임시 폴더의 BMP 파일을 여는 CreateFileW](/assets/images/malware-analysis/gandcrab/62.png)


![SystemParametersInfoW의 바탕화면 설정 인수](/assets/images/malware-analysis/gandcrab/63.png)



## 침해지표

| 항목 | 값 | 관찰 위치 |
|---|---|---|
| 표본 SHA-256 | `d77378dcc42b912e514d3bd4466cdda050dda9b57799a6c97f70e8489dd8c8d0` | 분석 대상 실행 파일 |
| 뮤텍스 | `Global\XlAKFoxSKGOfSGOoSFOOFNOLPE` | 

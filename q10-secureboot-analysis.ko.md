# BlackBerry Q10 Secure Boot 언락 분석 기술보고서

> BB10 Q10(Qualcomm MSM8960)의 보안 부팅을 리버스 엔지니어링하여, **서명된 `os0` 슬롯에서
> 수정 OS를 직접 부팅("언락")할 수 있는가**를 조사한 기록입니다. 시도한 모든 경로와,
> 각 경로가 왜 막혔는지를 근거(주소·코드 구조·실측 결과)와 함께 정리합니다.
>
> 본 문서는 이 저장소의 초기 README(공장 플래그를 "열린 질문"으로 서술)를 **확장·정정**하며,
> 이후 세션에서 완료한 전체 단계 감사를 반영합니다.
>
> 작업은 **본인 소유 기기**에서 적법한 보안 연구/교육 목적으로 수행했습니다.
> **개인키, NVRAM/eMMC 덤프, 기기 식별자(PIN·시리얼·IMEI)는 일절 포함하지 않습니다.**
> 모든 주소/오프셋은 모델 공통 부트로더 바이너리의 것이며 기기 식별 정보가 아닙니다.

---

## 0. 요약 (TL;DR)

- **목표:** 서명된 `os0`(QNX) 이미지를 수정해 직접 부팅.
- **결론:** **순수 소프트웨어·온디바이스로는 불가.** 부트 체인 `PBL → SBL1 → SBL2 → OS`이
  전부 Qualcomm **secboot3** + BlackBerry RIM 인증서 체인으로, **QFPROM OEM_PK_HASH(하드웨어 퓨즈)**
  에 앵커되어 제대로 구현돼 있음. 발견한 NVRAM 공장 플래그 약점은 **SBL2가 블록을 HMAC으로 재검증**
  하기 때문에 실효가 없음(실측으로 확정).
- **남은 경로:** 하드웨어 폴트 인젝션(글리치) 또는 secboot3 authenticator의 미발견 0-day —
  둘 다 본 연구(SW·정적분석) 범위 밖이며 성공 확률 낮음.
- **중요:** 본 기기의 실사용 목표였던 **Android chainload("Naples")는 이 언락이 전혀 필요 없음.**
  서명된 QNX를 그대로 부팅하고, 그 내부의 **미서명 영역**에서 Linux를 chainload하기 때문.
  "os0 직접 수정 부팅"은 연구 완결성 목표였음.

---

## 1. 대상 및 목표

| 항목 | 내용 |
|---|---|
| 기기 | BlackBerry Q10, SQN100-3 |
| SoC | Qualcomm MSM8960 (Snapdragon S4) |
| 부트로더 | RIM/BlackBerry 커스터마이즈 (Qualcomm secboot3 기반) |
| 상태 | 프로덕션 퓨즈(DEBUG=0), secure boot enforce |
| 목적 | 교육/보안 연구 (본인 소유, USB 물리 연결, autoloader/BootROM 복구 가능) |
| 연구 질문 | 서명된 `os0` 슬롯에서 **수정/미서명 OS를 부팅**할 수 있는가? |

---

## 2. 부트 체인과 신뢰 모델

```
PBL(마스크 ROM) ──▶ SBL1 ──▶ SBL2(RIM 최종 로더) ──▶ OS(QNX)  [TrustZone 병행]
       │               │               │
   OEM_PK_HASH      OEM_PK_HASH     임베디드 RIM CA
   (QFPROM 퓨즈)    (QFPROM 퓨즈)    (SBL2가 진짜라는 전제)
```

- **신뢰근(root of trust):** QFPROM(하드웨어 일회성 퓨즈)의 **OEM_PK_HASH**. 각 단계는
  다음 단계 이미지의 서명을 검증하고, 루트 인증서 해시를 이 퓨즈와 대조한다.
- **SBL2**는 `os0`/`os1` eMMC 영역에서 OS 이미지(QNX IFS)를 읽어 검증 후 실행한다.
- BB10에는 제조용 **factory 부팅 모드**가 있으며 NVRAM 플래그로 선택된다 — 이것이 1차 조사 대상.

### 분석 환경
- 대상 바이너리: eMMC `boot0` 파티션 덤프(2 MB). SBL1 + SBL2 + RIM 인증서 체인 포함.
- SBL2 매핑: 파일 `[0x4400, 0x3c400)` → 가상주소 `[0x2e030000, 0x2e068000)`.
- SBL1: ARM 코드, 베이스 `0x2a000000` 계열. 빌드 경로 문자열로 **Qualcomm secboot3** 확정.
- 도구: capstone(ARM/Thumb 디스어셈블), 수제 Python 분석 스크립트, zlib CRC32, SSH(디바이스 측 읽기/쓰기).

---

## 3. 시도한 언락 경로 (방법론)

### 3.1 수정 이미지 플래시 테스트 — 서명 범위 확정

- `os0` IFS(QNX 커널)의 **1바이트/타입 바이트를 변경**하고 IFS CRC32를 재계산해 플래시 →
  **red-LED(부팅 실패).** → SBL2가 os0 IFS에 **암호학적 서명을 강제**함을 실측 확인.
- 반면 **루팅된 type-4 OS**는 정상 부팅. → 루트/수정분은 **서명 검사 대상이 아닌 영역**
  (rcfs/ufs, 런타임)에 존재. 이것이 **Naples(QNX→Linux chainload) 설계가 서명 파훼 없이
  성립하는 이유.**

**시사점:** 서명은 오직 `os0` IFS(QNX 커널)에만 걸린다. 언락 = 이 서명을 무력화하는 것.

### 3.2 NVRAM Factory Flag 경로 — 메커니즘 분석

SBL2를 디스어셈블해 factory 게이트 로직을 복원:

| 함수 | 주소 | 역할 |
|---|---|---|
| OS-verify-main | `0x2e03fc5e` | OS 검증 진입 |
| GATE_c | `0x2e0302f4` | 게이트 결과 캐시(`0x2e0660ec`) |
| GATE | `0x2e0302a4` | factory/product/error 판정 |
| PRECOND | `0x2e030254` | NVRAM 레코드 선행 검사 |
| NVSETUP | `0x2e03a35e` | index→14바이트 이름 매핑(index 0 사용) |
| SET(=50) | `0x2e030310` | FactoryModeRemainingBootCount ← 50 |
| DECREMENT | `0x2e030368` | factory 부팅마다 카운트 감소 |
| load/boot | `0x2e0403b8` | 부팅 분기 |
| TYPE_GATE | `0x2e040bfa` | factory=type6 / product=type1·4 |

- 게이트가 읽는 레코드(NVSETUP index 0)는 **"FactoryModeRemainingBootCount"** — SET/DECREMENT
  형제 함수가 이를 증명. 값이 `[1..50]`이면 factory, `0`/미설정이면 product, 그 외 error.
- **핵심:** `load/boot`의 `0x2e0404ac`에서 `cmp r6,#0; bne factory`.
  - **product 분기**(`0x2e0404ce`)는 `bl ECC_FN`(`0x2e040a2c`) — **비대칭 서명(RSA) 검증 호출.**
  - **factory 분기**(`0x2e040502`)는 TYPE_GATE + OS_CRC만 — **ECC(서명) 호출 없음.**
  - → 정적으로 **factory 모드가 서명 검사를 건너뛴다는 것은 사실.** 게이트를 factory로
    만들 수만 있으면 서명이 우회된다.

### 3.3 NVRAM 실측 — 그리고 왜 전부 실패했는가

온디스크 NVRE 레코드 포맷(부록 B)과 SBL2 미러를 분석해, 게이트가 읽는 후보 키를 좁힌 뒤
**값=50으로 써서 재부팅 관측**(본인 소유 기기, USB·SSH, 비파괴 백업 후):

| 후보 키(블록 0xfd000) | 쓰기 | 재부팅 결과 | 해석 |
|---|---|---|---|
| `0x20160100` | value=50 | **product 부팅** | 게이트 무반응, decrement 없음 |
| `0x20050100` | value=50 | **product 부팅** | 동일 |
| `0x20060100` | value=50 | (동일 구조) | 동일 |

세 후보 모두 **factory로 전환되지 않음**(type-4 OS가 정상 부팅, red-LED 아님). OS의 nvram
매니저로 readback하면 값 50이 멀쩡히 보이는데도 **SBL2 게이트는 이 값을 반영하지 않음.**

**원인 규명 — 블록 레벨 HMAC 봉인:**

SBL2의 NVRAM 미러 빌더(`MIRRORBUILD 0x2e039c30`)는 각 소스 블록을 미러(`0x2e035900`)에 올리기
전에 **`VALIDATE 0x2e0396ca`** 로 검증한다. VALIDATE 내부:

1. `f_a82(0x2e039a82)` → `0x2e03108a` → **MMIO `0x1A500000`** 에서 32바이트를 읽음.
   이 주소는 MSM8960 **하드웨어 PRNG**(data@+0, status@+4 bit0, config@+0x100/+0x104; GCC
   클록게이트 `0x00900000`). 즉 **난수** — HMAC 키/논스 생성용.
2. 블록을 해시(`0x2e03948a` + `0x2e0398da`)하고, **HMAC**(`0x2e046252`/`0x2e046296`,
   크립토 코어 `0x2e048xxx`)으로 계산·`memcmp`(`0x2e0520ce`) 비교.
3. 불일치 시 VALIDATE 실패 → `MIRRORBUILD`가 `cbnz r0 → return 0`으로 **미러 빌드 중단.**

관련 문자열: `"hmac doesn't match!"`(`0x2e039b40`), `tzbsp_oem_do_hmac`, `tzbsp_oem_do_prng`,
`HMAC validation failed`, `QFPROM FuseData`, `initBootMode: failed to create RPMB_MODE_REC`,
`Cannot re-generate RPMB key. eMMC was provisioned with a bad RPMB key.`, `brCryptoVerifyTime`.

> **결론(확정):** 온디스크 NVRAM 레코드는 per-record **CRC32**만 갖지만, SBL2가 게이트를
> 읽는 경로는 그 레코드를 직접 보지 않고 **하드웨어 키(QFPROM/RPMB) 기반 HMAC으로 봉인된
> 블록**을 검증해 미러를 만든다. CRC만 고친 블록은 HMAC이 깨져 **VALIDATE에서 탈락 →
> 게이트가 우리 값을 영원히 못 봄.** OS nvram 매니저는 CRC만 보고 관대하게 읽어서 readback이
> 성공했던 착시였다.
>
> → **NVRAM-CRC 경로는 "틀린 키" 문제가 아니라 "위조 불가능한 HMAC" 문제이며, 확정적으로
> 막혀 있다.** (초기 README가 "2차 ECC 검사 하나를 건너뛴다"고 본 부분은, 게이트를 factory로
> 만들 수 없으므로 실효적으로 발동하지 않는다.)

### 3.4 QFPROM 퓨즈 맵 분석

- 공식적으로 **MSM8960 퓨즈 맵은 미공개**(S4 Pro 분석 문헌도 "publicly undocumented").
- 바이너리에서 실측 확정: **SECURITY_CONTROL 베이스 raw `0x00700000` / ECC-corrected 섀도
  `0x00704000`**(+0x4000, 완전 대칭). QFPROM 읽기 프리미티브 `0x2e0482b4`.
- SBL2 안에 **27-엔트리 퓨즈 디스크립터 테이블**(각 엔트리 = raw/corr 주소 + 2비트 마스크)을
  추출(부록 A). 이는 기능/설정 퓨즈 디코드용.
- secure-boot config 읽기 예: row `0x007000b0`의 비트 20–21(`tst #0x300000`), row `0x00700428`
  상태비트 등. bind/verify(`'Processor Bound & Verified'`) 경로가 사용.
- **성질:** OTP(일회성). 읽기는 가능(`tzbsp_qfprom_read_row`)하나, 프로덕션으로 이미 구워졌고
  **secure boot 무력화용 재작성 불가**(OEM_PK_HASH를 임의 키 해시로 변경 불가, 퓨즈 unburn 불가).

### 3.5 서명검증 감사 (버그/우회 관점)

os0 서명 검증 코어를 버그 관점으로 감사:

- **ECC_FN `0x2e040a2c`** → **VERIFY_CORE `0x2e047f40`(ARM 모드)**. VERIFY_CORE는 표준 **RSA**:
  bignum `mpi_read`/`exp_mod`(`0x2e059a00`)/`cmp`(`0x2e05a234`) — 검증된 mpi 라이브러리.
- **반환값/분기 폴러티: 견고.** load/boot를 정밀 추적한 결과, product OS는 `ECC_FN == 1`
  (VERIFY_CORE 성공)일 때만 부팅(→ USB 훅 0 → TYPE_GATE 통과). 서명 실패 시 다음 슬롯/노부팅.
  - 혼동 소지였던 결과 바이트 `[r5]=0xf`는 **성공이 아니라 실패 마커**였음(초기 오독 정정).
- **USB 훅 경로 `0x2e040334`(CHK334):** USB 다운로드 감지 시 `r0=2`로 **함수 리턴(다운로드
  모드 결과코드)** — 이미지를 부팅하는 경로가 아님. 실제 실행(`0x2e03fb6a` copy/exec)은
  **검증 성공 경로에서만** 도달. → 우회 아님.
- **퓨즈 종속성 앵커 `0x2e04890c`:** cert가 선언한 요구 비트와 실제 퓨즈를
  `bics (cert & ~fuse)`로 대조 → **cert 요구비트 ⊆ 퓨즈** 강제(HW_ID/SW_ID/안티롤백 바인딩).
  → **다운그레이드 경로(E) 차단됨.**
- **OS-verify 신뢰근:** SBL2는 OEM_PK_HASH(256비트)를 **직접 읽지 않음**(모든 QFPROM 읽기가
  2비트 config 필드). OS 서명 체인의 앵커는 SBL2에 **임베디드된 `RIM Attestation CA (secure)`
  인증서.** 이는 **SBL2 자신이 진짜라는 전제**에서만 안전 → 진짜 루트는 한 단계 위.

### 3.6 SBL1 감사 — 진짜 루트 링크

SBL1(SBL2를 로드·검증하는 단계)을 감사. 바이너리에 **빌드 소스 경로가 그대로** 박혀 있어
정체가 확정됨:

```
.../qct/eltron7/boot_images/1.0.x/core/boot/secboot3/msm8960/sbl1/sbl1_mc.c
.../secboot3/common/boot_pbl_authenticator.c      ← 이미지 인증기(서명검증)
.../secboot3/common/boot_loader.c
'SBL2 Image Loaded, Delta'                          ← SBL1이 SBL2를 로드
'RIM Attestation CA (secure)'                       ← 루트 CA (SBL1에도 사본)
'07 SHA256 HASH_ALG' + SHA-256/SHA-1 구현
```

- SBL1 = **stock Qualcomm secboot3**(커스텀 포크 아님, 소스 경로가 증명). `boot_pbl_authenticator.c`
  가 표준 RSA + cert-chain + **OEM_PK_HASH(QFPROM) 앵커**로 SBL2를 인증 후 로드.
- 이는 SBL2에서 이미 감사한 것과 **동일한 프리미티브**이며, 수백만 대에 배포돼 오래 검증된
  코드. **공개된 소프트웨어 우회가 없음.**

---

## 4. 종합 결론

```
PBL(마스크ROM) ─OEM_PK_HASH─▶ SBL1(secboot3) ─OEM_PK_HASH─▶ SBL2(RIM) ─임베디드 RIM CA─▶ OS(os0)
   (미보유)         감사: stock, 버그 없음        감사: 견고            감사: 견고
```

| 경로 | 상태 | 근거 |
|---|---|---|
| A. NVRAM factory 플래그 | ❌ 확정 사망 | 블록이 하드웨어키 HMAC으로 봉인(§3.3), 실측 null |
| B. 수정 OS 재서명 | ❌ 사망 | RIM 개인키 필요, OEM_PK_HASH가 뿌리 |
| C. 퓨즈 재작성 | ❌ 사망 | OTP, unburn 불가, 해시 교체 불가(§3.4) |
| D. 검증 구현 버그 | ⚠️ 극저확률 | SBL2 견고, SBL1=stock secboot3 → 공개 우회 없음(§3.5–3.6) |
| E. 안티롤백 다운그레이드 | ❌ 사망 | 퓨즈 종속성 바인딩으로 차단(§3.5) |
| F. 하드웨어 글리치 | ⚠️ 범위 밖 | 폴트 인젝션 — 장비 필요, SW 아님 |

- **순수 소프트웨어·온디바이스로 os0 서명을 깨는 언락은 없다**가 전 부트단계 감사로 뒷받침된
  결론. MSM8960 secure boot은 하드웨어 앵커(QFPROM) 기반으로 제대로 구현돼 있음.
- 실질적 언락의 핵심은 처음부터 불필요했음: **Naples(Android chainload)는 서명된 QNX를 그대로
  부팅하고 미서명 영역에서 Linux를 로드**하므로 서명 파훼가 필요 없다.

### 연구 과정의 자기정정 기록 (투명성)
이 연구는 여러 번의 재검증을 거쳤고, 그때마다 결론이 정교해졌다:
1. 초기: "NVRAM CRC-only 플래그로 ECC 스킵 가능" 추정 →
2. 실측: 세 후보 키 모두 무반응(product 부팅) →
3. 원인: 블록 레벨 **HMAC 봉인** 발견(틀린 키가 아님) →
4. 32바이트의 정체 = 하드웨어 **PRNG** 난수로 정정(초기 "저장된 MAC" 오독 수정) →
5. 서명검증 반환값 폴러티 오독 정정(= 실패 마커) →
6. 앵커를 SBL2→SBL1로 재배치, SBL1 = **stock secboot3** 확정.

---

## 5. 윤리 및 범위

- 본인 소유 기기, 적법한 리버스 엔지니어링/교육 목적.
- **포함하지 않음:** 개인키, NVRAM/eMMC 덤프, 기기 식별자(PIN·시리얼·IMEI), 벤더 펌웨어 바이너리.
- 파괴적 기법, 대량 타겟팅, 탐지 회피, 공급망 공격 등 해당 없음.
- 모든 디바이스 쓰기/재플래시는 **브릭 위험을 인지한 상태에서 본인이 직접** 수행했고,
  BootROM/autoloader 복구가 검증된 조건에서만 진행.

---

## 부록 A. 핵심 주소/오프셋 (SBL2 base `0x2e030000`)

| 기능 | 주소 |
|---|---|
| OS-verify-main | `0x2e03fc5e` |
| GATE_c / GATE / PRECOND | `0x2e0302f4` / `0x2e0302a4` / `0x2e030254` |
| NVSETUP / NVREAD / NAMELOOKUP | `0x2e03a35e` / `0x2e03a298` / `0x2e039b6c` |
| SET=50 / DECREMENT | `0x2e030310` / `0x2e030368` |
| load/boot / TYPE_GATE / OS_CRC | `0x2e0403b8` / `0x2e040bfa` / `0x2e040268` |
| ECC_FN / VERIFY_CORE(RSA,ARM) | `0x2e040a2c` / `0x2e047f40` |
| MIRRORBUILD / VALIDATE | `0x2e039c30` / `0x2e0396ca` |
| HMAC 코어 / memcmp | `0x2e046252`,`0x2e046296` / `0x2e0520ce` |
| PRNG 읽기(f_a82→) | `0x2e039a82` → `0x2e03108a` → MMIO `0x1A500000` |
| 스토리지 init/read | `0x2e049046` / `0x2e0490ae` |
| QFPROM read 프리미티브 | `0x2e0482b4` |
| QFPROM SECURITY_CONTROL | raw `0x00700000` / corrected `0x00704000` |
| SBL1 | ARM, base `0x2a000000` 계열, secboot3 `boot_pbl_authenticator.c` |

## 부록 B. 온디스크 NVRE 레코드 포맷 (48바이트 = 0x30)

```
+0x00  key        (4)   예: 0x20160100
+0x04  seq        (4)
+0x08  valCRC     (4)   = crc32(value 4바이트)           ← zlib CRC32
+0x0c  0          (4)
+0x10  reclen     (4)   = 0x30
+0x14  valsize    (4)   = 4
+0x18  hdrCRC     (4)   = crc32(record[0x00:0x18])
+0x1c  value      (4)
+0x20  "NVRE"     (4)   매직
+0x24  0xFF 패딩  (12)
```
- zlib CRC32: init `0xFFFFFFFF`, poly `0xEDB88320`, xorout `0xFFFFFFFF`.
- 관찰된 키(블록 0xfd000): `0x20160100`(값 0), `0x20050100`·`0x20060100`(미설정 0xffffffff),
  `0x20300100`(값 3). **이 per-record CRC는 OS 측에서만 유효**; SBL2 게이트는 블록 HMAC(§3.3)으로
  별도 검증.

## 부록 C. 재현에 사용한 도구 (이름만; 스크립트·키·덤프는 미포함)

- `capstone`(ARM/Thumb 디스어셈블) 기반 수제 Python 분석 스크립트(브루트포스 BL/BLX 콜사이트
  탐지, movw/movt 상수 복원, 문자열 xref).
- NVRAM 블록 편집기(레코드 값 + valCRC/hdrCRC 재계산), 비파괴 백업/복원, readback 검증.
- 디바이스 읽기/쓰기는 SSH 경유(개인키는 로컬에만 보관, 저장소 미포함).

---

*본 보고서는 분석 기록이며 익스플로잇/우회 수단을 제공하지 않습니다. 결론은 "해당 세대
secure boot은 하드웨어 앵커 기반으로 견고하다"입니다.*

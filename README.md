# OmniBurp

Burp Suite(Montoya API) 확장. 프록시를 지나는 트래픽 중 **타깃 스코프에 포함된 모든 통신**을 수집해 **OpenAPI 3.0** 명세로 정리하고,
로컬 브라우저 대시보드에서 엔드포인트 탐색, 통합 스캐너(체크박스로 점검 항목 선택), 퍼징(ffuf), JWT 분석·위조,
매직 디코더, 호출 흐름 분석을 수행합니다. **Claude Code**나 **GPT Codex**를 연결하면 AI 모델이 이 도구들을 직접 골라 실행하고,
통신에서 수집한 코드를 단위별로 오딧해 취약점을 저장하며, 엔드포인트마다 전술과 페이로드를 추천합니다.

| 뷰 | 내용 |
|---|---|
| **Projects** | 점검별 프로젝트 목록과 폴더 내용, 새로 만들기·전환·이름 변경·삭제. 사용 중인 프로젝트는 사이드바 맨 위에 항상 표시 |
| Overview | 수집 통계, 메서드/상태/호스트 분포, 플래그 요약 |
| Endpoints | 경로 템플릿(`/users/{userId}`), 파라미터·스키마·응답 샘플, 종류(API·GraphQL·SOAP·WebSocket·스트림·페이지·정적·프리플라이트)와 플래그 필터, WebSocket 메시지 기록, 프록시 기록 가져오기 |
| Fuzzer | 삽입 지점 선택(`${fuzz}` 미리보기) → 페이로드(사전/브루트/표현식/**스마트**) → 매처/필터 → ffuf 또는 내장 엔진 실행 → 이상 응답을 신호·점수로 정렬 |
| **AI orchestrator** | Claude Code / GPT Codex와 모델 선택(일반 계정으로 사용 가능, CVP·Daybreak는 선택) → **테스트**(계획·도구 선택·퍼징·증명) / **코드 오딧**(단위별로 읽고 저장) / **추천**(요청 없이 전술·페이로드만) |
| **Code audit** | 스코프 안의 통신에서 모은 코드(라이브러리 제외, 소스맵 원본 복원), 코드 단위별 AI 오딧 진행률, 저장된 취약점, 코드에만 있는 경로 확인, CodeQL·Semgrep 분석, 보고서 |
| **Scanner** | 대상 선택 → 취약점 분류별 체크박스로 점검 선택(옵션은 인라인) → 한 작업에서 순차 실행 → 결과 하나로 병합(심각도·점검·검색 필터, 요청/응답 상세) |
| JWT | 트래픽에서 관찰된 토큰 목록, 디코드, 헤더/페이로드 편집 후 재서명(HS/RS/PS/ES/none, 키 생성), 검증, 약한 시크릿 크랙, 공격 변형 생성, 캡처 요청에 재전송 |
| Decoder | 매직 디코드(URL·Base64/URL-safe·Hex·HTML·유니코드 이스케이프·gzip/zlib·Base32·JWT 중첩 자동 해제, 직렬화 포맷 탐지) + 수동 변환 체인. 요청/응답 뷰어에서 텍스트를 선택하면 **Decode selection** 버튼 표시 |
| Flow | 페이지→API, API→API 체인 그래프(Cytoscape) |
| **Security report** | 스캐너·AI 테스트·코드 오딧 결과를 점검 보고서 하나로 묶어 PDF·Word·HTML로 저장(한국어/영어) |
| Export | OpenAPI YAML/JSON 미리보기·다운로드(호스트/엔드포인트 선택) |
| Settings | 프록시(Burp 포트 자동 감지), 도구 경로·버전, 원클릭 설치, 스레드/레이트/타임아웃 |

사이드바는 **Attack**(AI orchestrator, Code audit, Scanner, Fuzzer) · **Utilities**(JWT, Decoder) · **Analysis**(Flow, Security report, Export) · **System**으로 묶여 있으며,
새 점검 기능은 사이드바가 아니라 Scanner의 체크박스 목록에 추가됩니다.

### Scanner 점검 목록

| 분류 | 점검 | 엔진 | 내용 |
|---|---|---|---|
| Access control | IDOR / access control | 내장 | 세션 교체·익명 재전송·ID 치환, 유사도 판정. 익명으로 열려 있는 공개 엔드포인트는 IDOR로 보지 않음 |
| Authentication & tokens | JWT attacks | 내장 | 만료 없음/alg none(수동), 약한 HMAC 시크릿 크랙, 서명 미검증·alg=none 수락·만료 토큰 수락(능동) |
| Access control | 403 / 401 bypass | 내장 | 거부된 경로를 끝 슬래시·인코딩·메서드·`X-Original-URL` 등으로 다시 요청. 로그인 화면이나 같은 거부 응답은 제외 |
| Access control | CORS misconfiguration | 내장 | 임의 Origin·`null`·접두/접미 일치 우회 반영과 자격 증명 허용 여부. 공개 응답은 보고하지 않음 |
| Injection | SQL injection | 내장 | 오류 기반(DB 오류 시그니처) + 불리언 기반(참/거짓 응답 비교, 2회 확인) |
| Injection | sqlmap | 외부 | 캡처 요청을 `-r`로 전달, 프록시 경유, 타임아웃 감시 |
| Injection | Template injection (SSTI) | 내장 | 10가지 템플릿 문법 산술 평가 + 엔진 지문(Jinja2·Tornado·Twig/Nunjucks·Mako·FreeMarker·ERB 등) |
| Injection | SSTImap | 외부 | 파라미터 단위 SSTImap 실행 |
| Injection | Prototype pollution (server-side) | 내장 | JSON `__proto__`/`constructor.prototype` — `json spaces` 들여쓰기 변화, 상속 속성 노출, 쿼리 문자열 경로. 탐지 후 원복 |
| Injection | Blind injection, out-of-band | 내장 | SSRF·명령 실행·XXE·로그 조회 페이로드가 **Burp Collaborator**로 보내는 접속을 확인(Burp Suite Professional 필요) |
| Deserialization | Insecure deserialization | 내장 | Java/.NET/ViewState/pickle/Ruby Marshal/PHP/node-serialize/YAML 탐지(원본·URL·Base64·Hex·gzip 래핑), 손상 객체 주입 오류 확인, Jackson `@class`·fastjson `@type`·Json.NET `$type` 다형성 타입 프로브 |
| Deserialization | ysoserial (Java gadget) | 외부 | Java 직렬화 지점에 ysoserial 가젯을 생성·재전송해 역직렬화 싱크 확정. 기본 가젯은 **URLDNS**(조회만 수행, 코드 실행 없음) |
| Business logic | Race condition | 내장 | 같은 요청을 동시에 여러 번 보내 한 번만 성공해야 할 동작이 여러 번 성공하는지 확인. 동작이 실제로 반복되므로 일괄 선택에서는 빠지며 직접 골라야 함(AI 테스트에서는 모델이 고를 수 있음) |
| Discovery | Hidden parameters | 내장 | 문서와 화면에 없는 파라미터(`debug`, `admin` …)와 코드에서 찾은 이름을 묶음으로 시험해 응답이 달라지는 것만 보고 |
| Framework / misconfiguration | Framework exposure & fingerprint | 내장 | Spring·Express·Django·Laravel·Rails·ASP.NET 등 지문, Actuator·.git·.env·GraphQL introspection·Swagger·H2 console·pprof 등 25개 경로(soft-404 비교), 디버그 페이지·스택 트레이스 |
| Known vulnerabilities (CVE) | Nuclei templates | 외부 | 심각도/태그/템플릿 지정, 지문 기반 태그 자동 선택 옵션 |

수집기는 엔드포인트에 `jwt`·`serialized`·`encoded` 플래그를 붙이고, 엔드포인트 상세의 **Decoded** 탭에서 파라미터·쿠키·인증 헤더 값을
자동 디코드해 보여줍니다.

## 한 번에 설치

필요한 환경(JDK 21·Go·Python 3·Git)과 외부 도구(ffuf·nuclei·sqlmap·SSTImap·ysoserial)를 설치하고 jar까지 빌드하는 스크립트가 있습니다. 다시 실행해도 안전합니다(기존 설치 재사용, 클론 업데이트).

```powershell
powershell -ExecutionPolicy Bypass -File scripts\setup.ps1
```

```bash
scripts/setup.sh
```

Python 도구 의존성은 도구 폴더의 전용 가상환경에만 설치되어 사용자 Python을 바꾸지 않습니다. 사전 설치를 건너뛰려면 `-SkipPrereqs`(PowerShell) / `SKIP_PREREQS=1`(bash), 빌드를 건너뛰려면 `-SkipBuild` / `SKIP_BUILD=1`.

## 빌드

요구 사항: JDK 21. (Gradle 래퍼 포함)

빌드 전용 스크립트가 가장 간단합니다(아래 Windows 루프백 회피 설정을 자동 적용):

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build.ps1
```

```bash
scripts/build.sh
```

또는 래퍼를 직접 호출해도 됩니다:

```powershell
.\gradlew.bat shadowJar
```

산출물: `build/libs/omniburp-all.jar` (Jackson은 `com.omniburp.shaded.*`로 재배치되어 포함, Montoya API는 미포함)

> **Windows 참고** — 일부 환경에서 JDK NIO가 `Unable to establish loopback connection`으로 실패합니다.
> `scripts\build.ps1`은 이를 자동으로 처리합니다. 래퍼를 직접 쓸 때는 유닉스 도메인 소켓 임시 경로를 지정하세요.
>
> ```powershell
> $env:JAVA_TOOL_OPTIONS = "-Djdk.net.unixdomain.tmpdir=$HOME\.jtmp"
> ```

## Burp에 로드

1. Burp Suite → **Extensions → Add** → Type: Java → `build/libs/omniburp-all.jar`
2. **OmniBurp** 탭에 대시보드 URL(토큰 포함)이 표시됩니다. **Open**으로 브라우저에서 엽니다.
3. 브라우저/앱 트래픽을 Burp 프록시로 보내면 엔드포인트가 실시간으로 수집됩니다.
   - Burp Target Scope가 설정되어 있으면 스코프 안의 통신을 **종류와 관계없이 모두** 수집하고, 스코프 밖은 수집하지 않습니다.
   - 스코프가 없으면 API 형태의 호출만 수집합니다(정적 리소스 제외, 페이지는 Flow 그래프용으로만 기록).
   - 스코프를 나중에 지정하면 이미 프록시 기록에 있던 통신도 자동으로 가져옵니다. **Settings → 트래픽 수집**에서 동작을 바꿀 수 있습니다.

### 프로젝트와 저장

점검마다 폴더가 하나씩 있고, 수집한 트래픽과 모든 점검 결과가 그 안에 저장됩니다. 직접 지우기 전에는 사라지지 않으며 Burp를 다시 시작해도 그대로 이어집니다.

```
~/.omniburp/projects/
├─ 고객사 A 2026/
│  ├─ project.json    이름, 메모, 요약 수치
│  ├─ traffic/        엔드포인트별 요청·응답, 호출 흐름
│  ├─ code/           통신에서 모은 코드와 정적 분석 결과
│  ├─ audits/         사이트별 AI 코드 오딧 결과
│  ├─ scans/          스캐너 결과
│  ├─ fuzz/           퍼저 결과(.json)와 주고받은 요청·응답(.zip)
│  ├─ ai/             AI 테스트·오딧·추천 기록
│  ├─ sessions.json   권한 점검용 계정
│  └─ report.json     보고서에 입력한 내용
└─ 고객사 B 2026/
```

- 저장된 Burp 프로젝트 파일을 열면 같은 이름의 프로젝트가 만들어지고, 다음에 그 파일을 열 때 자동으로 연결됩니다. 임시 프로젝트에서는 마지막에 쓰던 프로젝트가 열립니다.
- 다시 시작하면 Burp 프록시 기록에서 아직 가져오지 않은 통신만 추가합니다.
- Burp를 두 개 띄우면 서로 다른 프로젝트를 씁니다. 다른 창에서 열려 있는 프로젝트는 열거나 지울 수 없습니다.
- 점검이 실행 중이면 프로젝트를 바꿀 수 없습니다. 실행 중에 Burp가 종료되면 그때까지 찾은 결과가 남고 "취소됨"으로 표시됩니다.
- 결과는 하나씩 또는 목록 단위로 지울 수 있고, 프로젝트를 지우면 폴더째 삭제됩니다. 목록에는 최근 20개가 먼저 보이고 나머지는 **이전 결과 더 보기**로 엽니다.
- 로컬 소스 폴더는 경로와 코드를 저장하지 않으므로 다시 시작하면 다시 추가해야 합니다. 그 코드의 오딧 결과는 남습니다.

> 폴더에는 로그인 쿠키를 포함한 요청과 응답 원문이 암호화 없이 들어 있습니다. Burp 프로젝트 파일처럼 관리하세요.

### 수집·테스트되는 통신

| 종류 | 수집 방식 | 삽입 지점(스캐너·퍼저 공통) |
|---|---|---|
| 페이지 요청(`.do`, `.jsp`, `.aspx`, `.php` …) | 문서 이동 요청도 엔드포인트로 기록 | 경로, 쿼리, 쿠키, 헤더, 폼 |
| ASP.NET 포스트백 / 핸들러 | `__EVENTTARGET`, 버튼, `?handler=`, `?action=`별로 분리 | 폼 필드 |
| multipart 업로드 | 파일 내용은 줄여서 보관, 재전송 가능한 형식 유지 | 필드 값, 파일 이름, 파일 내용 |
| SOAP / XML | SOAPAction 또는 본문 첫 요소별로 분리 | 요소 값, 속성(XML 이스케이프 적용) |
| GraphQL / JSON-RPC | 오퍼레이션별로 분리 | 변수, 문서 안의 문자열 인자 |
| WebSocket / Socket.IO | 메시지 종류별로 분리, 재전송 시 앞선 메시지(인증·구독)를 먼저 보냄 | JSON 필드 또는 메시지 전체, 핸드셰이크의 쿼리·쿠키 |
| SSE, 롱폴링 등 응답이 끝나지 않는 요청 | 15초 뒤 요청만 먼저 기록하고 응답이 오면 채움 | 위와 동일 |
| 프리플라이트, 정적 파일, 그 밖의 메서드 | 기록하되 목록에서는 기본으로 숨김 | 위와 동일 |
| 그 밖의 텍스트 본문 | 그대로 기록 | 본문 전체(`@raw`) |

바이너리 WebSocket 프레임은 기록(hex)만 하고 테스트하지 않습니다. sqlmap·SSTImap·ffuf로는 WebSocket 메시지를 보내지 않으며, WebSocket은 내장 점검과 내장 퍼저로 테스트합니다.

### 스마트 퍼징

페이로드 유형에서 **스마트**를 고르면 삽입 지점의 이름·값·타입에 맞는 세트(sqli, nosqli, ssti, xss, cmdi, traversal, ssrf, redirect, crlf, ldap, idor, types …)를
자동으로 고르고, 위치에 맞게 인코딩해 내장 엔진으로 보냅니다. 모든 응답은 원본 요청의 응답 및 서로와 비교되어 `sql-error`, `boolean-diff`,
`reflected-html`, `other-object`, `open-redirect`, `slow`, `rare-response` 같은 신호와 점수가 붙습니다. SQL 페이로드에는 `OR` 조건을 넣지 않아
UPDATE/DELETE 문의 조건이 넓어지지 않습니다.

### AI 오케스트레이터

컴퓨터에 설치된 AI CLI를 화면 없이 실행하고, OmniBurp가 여는 로컬 MCP 서버에만 연결합니다. 모델은 수집된 통신을 읽고 계획을 세운 뒤
엔드포인트마다 필요한 도구를 고릅니다.

1. CLI에 한 번 로그인합니다. OmniBurp는 로그인 정보를 읽거나 저장하지 않습니다. CLI가 PATH에 없으면 대시보드의 **모델** 카드에 전체 경로가 포함된 명령이 표시됩니다.

   ```powershell
   claude auth login
   ```

   ```powershell
   codex login
   ```

   **요금.** OmniBurp는 AI API를 직접 호출하지 않고 설치된 CLI를 그 로그인 상태로 실행합니다. 구독(Claude Pro·Max, ChatGPT)으로 로그인했다면 구독 사용량에서 차감되고,
   API 키로 로그인했거나 `ANTHROPIC_API_KEY`·`CODEX_API_KEY` 환경 변수가 있으면 API 요금이 청구됩니다. 지금 어느 쪽인지 **모델** 카드에 표시됩니다.
   실행 카드의 "API 환산" 금액은 CLI가 계산한 참고값이며, 구독으로 실행하면 청구되지 않습니다.

2. **AI orchestrator**에서 대상(타깃 스코프 전체 또는 직접 선택), 모델, 집중할 내용, 요청 수·시간 한도를 정하고 시작합니다.
3. 계획, 도구 호출, 발견 항목이 실시간으로 표시됩니다. 발견 항목마다 증거가 된 요청과 응답이 붙고, 바로 제출할 수 있는 보고서(Markdown)로 복사하거나 내려받을 수 있습니다.

**CVP나 Daybreak 승인이 없어도 모델을 고르고 실행할 수 있습니다.** 목록은 "모든 계정에서 사용 가능"과 승인 계정 전용으로 나뉘고 기본값은 항상 일반 모델입니다.
계정에서 쓸 수 없는 모델이나 프로그램을 고르면 실행이 실패하지 않고 일반 모델로 바꿔 계속하며, 바뀐 사실을 실행 카드에 표시합니다.

> 모델을 고를 수 있는 것과 모델이 작업을 받아들이는 것은 다릅니다. 승인이 없는 계정에서는 허가받은 대상이라도 제공사가 보안 작업을 거절할 수 있습니다.
> 2026-12-23에 Daybreak가 없는 ChatGPT 계정으로 로컬 랩을 시험했을 때 `gpt-6.3-astra`는 코드 오딧과 추천을 모두 거절했고, `gpt-6-astra`는 코드 오딧을 거절하고 추천에서는 페이로드를 빼고 검토 의견만 냈습니다.
> 같은 날 Claude Code의 기본 모델 `claude-opus-5-6`은 같은 랩에서 코드 오딧, 추천, 테스트를 모두 끝까지 수행했습니다. 결과는 계정과 대상에 따라 다를 수 있습니다.
> OmniBurp는 거절을 우회하지 않고 이유를 표시한 뒤 멈춥니다. 수집, 코드 단서와 경로 추출, CodeQL·Semgrep 분석, 스캐너, 스마트 퍼징은 AI 없이 동작합니다.

| 제공자 | 모델 | 보안 작업용 접근(선택) |
|---|---|---|
| Claude Code | Opus 5.6, Sonnet 5.6, Mythos 5.2, Fable 5.2, Haiku 5.5, 또는 ID 직접 입력 | **CVP**(Cyber Verification Program): 전용 모델 ID는 없고, Anthropic이 조직을 인증하면 같은 모델이 보안 작업을 덜 거절합니다 |
| GPT Codex | 로그인한 계정에서 쓸 수 있는 모델 목록을 자동으로 읽음, 또는 ID 직접 입력 | **Daybreak**: 모델과 함께 사이버 액세스 프로그램(`daybreak_blue` 등)을 고릅니다. `gpt-daybreak-blue-latest`는 ChatGPT 로그인으로는 쓸 수 없고 OpenAI API 키 로그인이 필요합니다 |

| 모드 | 하는 일 | 대상에 보내는 요청 |
|---|---|---|
| 테스트 | 통신과 코드를 함께 읽고 계획을 세운 뒤 점검·스마트 퍼징·단일 요청(동시 전송 포함)을 골라 취약점을 증명 | 있음(한도 적용) |
| 코드 오딧 | 수집한 코드를 단위별로 하나씩 읽고 결과를 저장. "검증"을 켜면 찾은 취약점을 실제 요청으로 확인 | 검증을 켠 경우만 |
| 추천 | 엔드포인트마다 노릴 취약점, 이유, 순서, 판정 기준, 삽입 지점별 페이로드, 쓸 점검을 제안. 버튼 하나로 퍼징·점검·AI 테스트로 이어짐 | 없음 |

모델이 쓸 수 있는 도구: 엔드포인트 조회, 점검 목록·실행(내장 점검과 sqlmap·SSTImap·nuclei·ysoserial), 스마트 퍼징(자동 세트 또는 모델이 만든 페이로드),
단일 요청 전송, 코드 읽기·검색, CodeQL·Semgrep 실행, 코드에서 찾은 경로 확인, Collaborator 페이로드, 디코드, 계획 갱신, 취약점 보고.

**브라우징 중 자동 실행**을 켜면 새로 수집된 코드를 오딧하고 새 엔드포인트의 테스트를 추천합니다. 기본은 꺼져 있고, 켜도 대상에는 요청을 보내지 않으며, 시간당 실행 수를 제한할 수 있습니다.

**사용량 한도에 걸렸을 때**: 구독의 5시간·주간 한도에 도달하면 실행이 실패로 끝나지 않고 **일시정지**됩니다. 그때까지의 결과와 남은 작업은 저장됩니다.

- CLI가 알려 준 해제 시각이 지나면 멈춘 곳부터 자동으로 이어갑니다. 시각을 알려 주지 않으면 30분마다 다시 시도합니다. 자동 이어하기는 실행 전에 끄거나 일시정지된 카드에서 끌 수 있습니다.
- 자동으로 이어지려면 Burp가 켜져 있어야 합니다. Burp를 다시 시작했다면 카드의 **이어하기**를 누르세요.
- 기다리지 않고 다른 모델로 이어갈 수도 있습니다. 왼쪽에서 모델을 고르면 카드에 해당 버튼이 나타납니다.
- 직접 중지했거나 오류·시간 한도로 멈춘 실행도 남은 작업이 있으면 이어갈 수 있습니다. 코드 오딧은 이미 끝낸 단위를 다시 읽지 않습니다.
- 크레딧 소진처럼 풀리는 시각이 없는 경우에는 자동으로 이어가지 않습니다.

다음 제한은 프롬프트가 아니라 서버에서 강제합니다.

- 선택한 대상(선택하지 않으면 타깃 스코프 안)만 테스트할 수 있고, 호스트는 바꿀 수 없습니다.
- DELETE·삭제·로그아웃처럼 파괴적으로 보이는 요청은 허용하지 않으면 거부합니다. 이름과 메서드로 판단하므로 놓칠 수 있습니다. 운영 환경에서는 대상을 직접 고르세요.
- 요청 수와 시간 한도를 넘으면 작업을 멈춥니다. 외부 도구가 보내는 요청은 셀 수 없어 한도에 포함되지 않습니다.
- 모델은 외부 도구의 자유 입력 옵션(명령줄로 전달되는 값)을 바꿀 수 없고, CLI의 셸·파일·웹 도구는 꺼져 있습니다.
- 보고하려면 실제로 주고받은 요청을 증거로 지정해야 합니다.

> 실행하는 동안 대상의 요청과 응답이 Anthropic 또는 OpenAI로 전송됩니다. 쿠키, 토큰, 비밀번호는 기본으로 가려서 보내지만 개인정보 같은 본문 내용은 가리지 않습니다.

### 코드 오딧

1. 스코프 안의 응답에서 JavaScript, HTML 인라인 스크립트, 소스맵(원본 파일)을 모읍니다. 라이브러리(jQuery, React, `node_modules` 등)는 제외합니다. 직접 가진 소스 폴더도 추가할 수 있습니다.
2. 코드를 함수·클래스 경계에서 **코드 단위**로 나눕니다. 위험해 보이는 단위부터 AI가 하나씩 읽고 `취약 / 이상 없음 / 불명확`을 남깁니다. 단위 수가 많으면 세션을 나눠 이어서 진행합니다.
3. 취약점은 코드 위치, 데이터 흐름, 페이로드, 검증 방법과 함께 프로젝트 폴더의 `audits`에 저장됩니다. 내용이 바뀌지 않은 단위는 다시 오딧하지 않습니다.
4. 코드를 읽어서만 찾은 취약점은 **미검증**, 실제 요청으로 증명한 것은 **검증됨**으로 구분합니다. 오탐·수정됨은 직접 표시할 수 있습니다.

**일부 코드만 오딧하기**: 오딧 범위를 전체, 선택한 API와 관련된 코드, 선택한 코드 중에서 고릅니다. 실행 전에 대상 단위 수와 목록이 표시됩니다.

- API를 고르면 그 API를 호출하는 코드 단위가 대상이 됩니다. 페이지나 스크립트를 고르면 응답에 든 코드와 그 페이지가 불러온 스크립트가 포함됩니다. 코드가 경로를 조각내어 만드는 경우에는 찾지 못할 수 있습니다.
- 엔드포인트 상세의 **코드 오딧**, 코드 오딧 화면의 단위 체크박스와 파일·경로별 **오딧** 버튼으로도 바로 시작할 수 있습니다.

**테스트 예시**: 취약점마다 그대로 보낼 수 있는 요청(비교용 정상 요청과 페이로드를 넣은 요청), curl 명령, 판정 기준이 붙습니다. 쿠키와 헤더는 수집한 요청에서 가져옵니다. 브라우저에서 확인하는 취약점은 열어 볼 주소나 테스트 페이지를 보여줍니다.
Burp 안에서는 **Repeater로 보내기**로 바로 열 수 있습니다. 예시는 AI가 작성하므로 보내기 전에 대상과 값을 확인하세요. 보고서에서는 인증 정보를 가립니다.

코드 화면은 탐지된 줄과 표현식을 강조하고 나머지는 접어서 보여줍니다. 한 줄로 압축된 번들도 문장 단위로 나눠 해당 부분만 표시합니다. 코드가 바뀌면 탐지 당시의 코드를 보여줍니다.

정적 분석기는 단서를 더하는 역할입니다. **CodeQL**이 설치되어 있으면 먼저 쓰고(함수와 파일을 넘나드는 데이터 흐름 추적), 없으면 Semgrep/Opengrep을 씁니다. 결과는 해당 코드 단위에 붙어 AI가 하나씩 확인합니다.
다른 곳에서 만든 SARIF 파일도 가져올 수 있습니다. **Settings → AI 오딧 지침**에 쓰던 오딧 스킬(`SKILL.md`)을 지정하면 AI가 그 지침을 따릅니다.

### 점검 보고서

**Analysis → Security report**에서 만듭니다. 왼쪽에서 정하면 오른쪽 미리보기에 바로 반영됩니다.

- 구성: 표지, 요약(심각도별 건수와 우선 조치 대상), 범위, 취약점별 설명·재현 방법·근거·조치 방법, 점검 항목별 결과(하지 않은 점검 포함), 부록(심각도 기준, 엔드포인트 목록)
- 같은 취약점이 여러 곳에 있으면 한 항목으로 묶고, 오탐으로 표시한 것은 뺍니다. 항목마다 제외하거나 심각도를 바꿀 수 있습니다.
- 코드에서만 확인한 취약점은 요청으로 확인한 것과 구분해 표시합니다.
- 쿠키, 토큰, 비밀번호, 개인 키는 `<secret-1>` 같은 표시로 바꿉니다. 응답 본문의 **개인정보는 가리지 않으니** 내보내기 전에 확인하세요.
- PDF는 브라우저의 인쇄 창에서 "PDF로 저장"을 고릅니다.

보고서에는 사용 중인 프로젝트의 결과만 들어갑니다. 제목, 총평, 제외한 항목, 바꾼 심각도도 프로젝트에 저장됩니다.

### 버그바운티 프로그램 설정

**Settings → 버그바운티 프로그램**에서 모든 요청에 붙일 식별 헤더, AI가 지켜야 할 규칙, 모든 도구를 합친 요청 속도 제한을 정합니다. 헤더와 속도 제한은 내장 엔진과 외부 도구에 모두 적용됩니다.

대시보드는 `127.0.0.1`의 17860–17862 포트(모두 사용 중이면 임의 포트)에서 열립니다.

## 개발용 서버 (Burp 없이)

데모 트래픽(alice/bob/admin 세션, 외부 호스트 포함)을 채운 대시보드를 단독 실행합니다.

```powershell
java -cp build\libs\omniburp-all.jar com.omniburp.DevServer --port 17999
```

- `--no-demo` : 데모 트래픽을 넣지 않음
- 프로젝트는 실제 점검과 섞이지 않게 `~/.omniburp/dev/projects`에 저장됩니다.
- 설정은 `~/.omniburp/dev-settings.json`에 저장됩니다. (Burp 안에서는 Burp preferences `omniburp.settings`)

## 외부 도구

OmniBurp는 도구를 **번들하지 않고** 외부 프로세스로 실행합니다. 모든 도구 트래픽은 설정된 프록시(기본 `127.0.0.1:8080`)를
경유하며, `X-OmniBurp-Tool` 헤더가 붙어 수집 대상에서 제외됩니다.

| 도구 | 용도 | 탐색 위치 / 설치 |
|---|---|---|
| [ffuf](https://github.com/ffuf/ffuf) | Fuzzer | PATH, `~/go/bin`, `~/.omniburp/tools/bin` / `go install` |
| [nuclei](https://github.com/projectdiscovery/nuclei) | Scanner → Nuclei | 위와 동일 / `go install` |
| [sqlmap](https://github.com/sqlmapproject/sqlmap) | Scanner → sqlmap | `~/.omniburp/tools/sqlmap` / `git clone` (Python 3 필요, 추가 의존성 없음) |
| [ysoserial](https://github.com/frohoff/ysoserial) | Scanner → ysoserial | `~/.omniburp/tools/ysoserial/ysoserial-all.jar` / 릴리스 jar 다운로드 (Java 필요; Java 9+에서는 `--add-opens` 자동 적용) |
| [SSTImap](https://github.com/vladko312/SSTImap) | Scanner → SSTImap | `~/.omniburp/tools/SSTImap` / `git clone` + 도구 전용 venv(`.venv`)에 `requirements.txt` 설치 (Python 3 필요) |
| [CodeQL CLI](https://github.com/github/codeql-cli-binaries) | Code audit | `~/.omniburp/tools/codeql`, PATH / 공식 릴리스 다운로드(약 420 MB, SHA-256 확인) |
| [Semgrep](https://github.com/semgrep/semgrep) / Opengrep | Code audit | PATH, `~/.omniburp/tools/semgrep` / 전용 venv에 `pip install` |

Python 도구의 의존성은 도구 폴더의 전용 가상환경에 설치되므로 사용자 Python 패키지 버전을 바꾸지 않습니다.

Settings 뷰의 **Install** 버튼은 위 방식으로 설치를 시도합니다. Go가 없거나 실행이 막힌 환경에서는 공식 릴리스 바이너리를
`~/.omniburp/tools/bin`에 직접 두면 됩니다.

> 프록시 포트가 Burp가 아닌 다른 프로세스(예: WSL relay)에 잡혀 있으면 도구 요청이 멈추거나 모두 실패합니다.
> 작업 시작 시 경고가 표시되며, **Settings → Auto-detect Burp port**로 실제 Burp 리스너를 찾을 수 있습니다.

## 보안 모델

- 대시보드는 루프백에만 바인딩됩니다.
- 모든 `/api/*` 요청은 무작위 토큰(`X-OmniBurp-Token` 헤더 또는 `?t=`)이 필요합니다.
- `Host` 헤더를 검사해 DNS 리바인딩을 차단합니다.
- AI용 MCP 서버는 별도 루프백 포트에서 열리며, 실행마다 새로 만드는 토큰이 있어야 하고 실행이 끝나면 토큰이 무효가 됩니다. 브라우저에서 온 요청은 거부합니다.
- CSP `script-src 'self'` — 인라인 스크립트 없음, 프런트엔드 라이브러리는 jar에 포함(외부 CDN 미사용).
- 스캔/퍼징은 **허가받은 대상에만** 사용하세요.

## 구조

```
com.omniburp
├─ OmniBurpExtension / OmniBurpCore / DevServer
├─ collect   트래픽 정규화, 경로 템플릿, 스키마 추론, 인증 감지, ApiRepository
├─ openapi   OpenAPI 3.0.3 내보내기
├─ ai        Claude Code·Codex 실행, MCP 서버와 도구, 한도·마스킹, 자동 실행, 추천, 보고서
├─ code      코드 수집, 단서 추출, 코드 단위 분할, 오딧 저장소, CodeQL·Semgrep 연결, 경로 확인
├─ fuzz      삽입 지점, 페이로드 생성, 매처, ffuf 엔진
├─ idor      세션 교체·ID 치환 엔진, 유사도
├─ scan      ScanCheck 플러그인, ScanManager(작업·병합), Finding, OptionSpec
│  └─ checks IDOR, JWT, 403 우회, CORS, OOB, 경쟁 상태, 숨은 파라미터, SQLi, sqlmap, SSTI, SSTImap, Prototype pollution, Deserialization, ysoserial, Framework, Nuclei
├─ jwt       JWT 파싱·서명(HS/RS/PS/ES)·키(PEM/JWK)·공격 변형·크랙
├─ decode    코덱, 매직 디코더, 변환 체인, 직렬화 포맷 탐지
├─ flow      흐름 그래프 빌더
├─ tools     외부 프로세스 실행, 툴체인 탐색·설치
├─ settings  AppSettings, Burp 프록시 감지
├─ project   점검별 프로젝트 폴더, 결과 저장소
├─ report    점검 보고서 자료 수집, HTML·Word 출력
├─ server    대시보드 HTTP 서버 / REST API
└─ burp      Montoya 어댑터(수집기, HTTP 송신, Swing 탭)
```

### 점검 추가하기

`ScanCheck`를 구현해 `OmniBurpCore`에서 `scans.register(...)`로 등록하면 Scanner에 체크박스로 나타납니다.
`category()`가 그룹을, `options()`(`OptionSpec.bool/number/text/select/multi`)가 인라인 옵션 UI를 결정하므로 프런트엔드 수정은 필요 없습니다.
요청은 `ctx.send(...)`(도구 마커 헤더 자동 부착), 결과는 `ctx.finding(Finding.of(...))`, 외부 프로세스는 `ToolRunner`를 사용하세요.

## 취약 랩 (로컬 QA 대상)

테스트 소스에 의도적으로 취약한 로컬 서버 3종이 있습니다. 모두 `127.0.0.1`에만 바인딩됩니다.

| 랩 | 언어 | 취약점 | 안전한 비교 대상 |
|---|---|---|---|
| `VulnLab` | Java (H2 DB, Jackson) | SQLi(오류/불리언), JWT(약한 시크릿·alg none·서명 미검증·만료 무시), IDOR, Java 역직렬화 쿠키(ysoserial 가젯 포함), Jackson `@class`, Actuator/.git/GraphQL/OpenAPI 노출, 스택 트레이스 | Prepared statement 검색, 소유자 확인 리소스 |
| `py_lab.py` | Python (Jinja2) | SSTI(쿼리·JSON), pickle 쿠키 | 템플릿 변수로 전달하는 엔드포인트 |
| `pp_lab.js` | Node.js | 프로토타입 오염(재귀 merge, 쿼리 파서) | `__proto__`를 거르는 merge |

역직렬화 지점은 허용 목록 필터로 제한되어 증상(오류)은 그대로 보이지만 코드 실행에는 쓸 수 없습니다. Jinja2 SSTI는 실제로 동작하므로 랩은 로컬 테스트용으로만 실행하세요.

```powershell
.\gradlew.bat runLab
```

세 랩을 띄우고, 사용자 브라우징처럼 트래픽을 수집한 대시보드(`http://127.0.0.1:17998/?t=…`)를 엽니다. Python(jinja2)·Node가 없으면 해당 랩은 건너뜁니다.

## 테스트

```powershell
.\gradlew.bat test
```

- `CoreSmokeTest` — 템플릿, 스키마, 페이로드, OpenAPI, 파서
- `E2eLocalServerTest` — 실제 대시보드 서버(토큰·Host 검사, 자산, 수집, 내보내기, 설정, Scanner 카탈로그/검증, IDOR 점검, 흐름)
- `LabE2eTest` — 취약 랩 대상 기능별 E2E: 수집 플래그·토큰 추적, SQLi, SSTI, 프로토타입 오염, 역직렬화, 프레임워크 노출, JWT 점검,
  JWT 도구(크랙·위조·재전송·RS/ES 서명), 디코더, IDOR, 다중 점검 병합 — 각 점검은 안전한 비교 대상에서 오탐이 없어야 통과
- `AiToolsTest` — AI가 쓰는 도구의 제한: 대상, 파괴적 요청, 한도, 옵션, 인증 정보 마스킹, 증거 확인, MCP 인증
- `AiOrchestratorE2eTest` — 두 CLI를 흉내 내는 실제 자식 프로세스로 실행부터 발견 항목까지 확인 (AI 서비스에는 접속하지 않음)
- `BountyE2eTest` — 코드 단위별 오딧·검증·저장·재시작 후 유지, 추천에서 퍼징까지, 자동 실행, 새 점검 5종(각각 안전한 비교 대상 포함), 프로그램 헤더와 속도 제한, 보고서 마스킹, 점검 보고서 병합
- `ResumeE2eTest`, `UsageLimitTest` — 사용량 한도에서 일시정지, 자동·수동 이어하기, 다른 모델로 이어하기, 재시작 후 이어하기, 두 CLI의 한도 문구 해석
- `ScopeE2eTest`, `CodeScopeTest` — API·파일·단위로 제한한 오딧, API와 코드 연결
- `TestExamplesTest` — 테스트 예시 요청 조립(세션, 인코딩, 가려진 값 복원, 보고서 마스킹)
- `ProjectsTest`, `ProjectsE2eTest` — 재시작·비정상 종료 후 모든 결과 유지, 프로젝트 분리·전환·이름 변경·삭제, Burp 프로젝트 파일 연결, 손상된 파일 처리
- `ReportDocumentTest`, `SecretsTest`, `BillingTest` — 보고서 파일(대상의 텍스트가 마크업으로 동작하지 않음, Word 파일 구조), 인증 정보 가리기, 구독·API 키 구분
- `CodeAnalysisTest`, `CodeUnitsTest`, `InstallZipTest` — 단서 추출, 단위 분할, SARIF 가져오기(예제 파일), 다운로드 체크섬 확인
- `ExternalToolsE2eTest` — 실제 nuclei·sqlmap·SSTImap을 테스트 프록시 경유로 랩에 실행 (도구가 없으면 건너뜀)
- `FfufFlowTest` — 실제 ffuf를 테스트 프록시 경유로 실행 (ffuf 없으면 건너뜀)

서드파티 구성 요소는 [SBOM.md](SBOM.md)를 참고하세요.

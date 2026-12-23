/* Korean for texts the server writes: scanner checks and their options, findings, fuzzer sets and signals, code leads.
   Exact texts go into the dictionary; texts with values in them are patterns, tried in order by OB.tx. */
(function () {
  'use strict';
  var OB = (window.OB = window.OB || {});
  OB.DICT = OB.DICT || {};
  var INSTALL = ' 설정 → 도구에서 설치하세요.';
  OB.DICT.ko = Object.assign(OB.DICT.ko || {}, {
    // categories
    'Authentication & tokens': '인증과 토큰', 'Injection': '인젝션', 'Deserialization': '역직렬화', 'Business logic': '비즈니스 로직', 'Discovery': '탐색',
    'Framework / misconfiguration': '프레임워크 / 설정 오류', 'Known vulnerabilities (CVE)': '알려진 취약점 (CVE)', 'built-in': '내장',

    // checks
    'IDOR / access control': 'IDOR / 접근 제어',
    "Replays each request as every saved session (and anonymously) and with other users' ids; flags same-as-owner responses (horizontal IDOR) and lower-privilege successes (vertical escalation). Manage sessions from the Scanner.":
      '저장한 모든 세션과 비로그인 상태로, 그리고 다른 사용자의 ID로 바꿔 각 요청을 다시 보냅니다. 소유자와 같은 응답이 오면 수평 IDOR, 낮은 권한으로 성공하면 수직 권한 상승으로 표시합니다. 세션은 스캐너에서 관리합니다.',
    'Baseline (owner)': '기준 (소유자)', 'Captured request (as recorded)': '수집된 요청 그대로', 'Owner privilege': '소유자 권한', 'Used when the baseline is the captured request': '기준이 수집된 요청일 때 사용합니다',
    'guest (0)': '비회원 (0)', 'user (1)': '일반 사용자 (1)', 'admin (2)': '관리자 (2)', 'super admin (3)': '최고 관리자 (3)',
    'Swap resource ids': '리소스 ID 바꾸기', 'Replays with ids observed in other sessions / neighbouring ids': '다른 세션에서 본 ID나 인접한 ID로 다시 보냅니다', 'Similarity threshold': '유사도 기준',
    'JWT attacks': 'JWT 공격',
    'For requests carrying a JWT: tampered signature, alg=none (4 spellings), weak HMAC secret (offline, 170+ words), expired-token acceptance and missing exp.':
      'JWT가 담긴 요청을 대상으로 서명 변조, alg=none(표기 4종), 약한 HMAC 비밀키(오프라인, 단어 170개 이상), 만료된 토큰 허용, exp 누락을 확인합니다.',
    'Crack HMAC secret offline': 'HMAC 비밀키 오프라인 크랙', 'Extra secrets (one per line)': '추가 비밀키 (한 줄에 하나)', 'Tried before the built-in list': '내장 목록보다 먼저 시도합니다',
    'Send forged tokens': '위조 토큰 보내기', 'Signature, alg=none and expiry probes': '서명, alg=none, 만료 확인',
    '401 / 403 bypass': '401 / 403 우회',
    'For endpoints that answered 401 or 403: path spelling variants, rewrite headers and claimed internal addresses, each success confirmed twice against a control request.':
      '401이나 403으로 응답한 엔드포인트에 경로 표기 변형, URL 재작성 헤더, 내부 주소로 속이는 헤더를 보냅니다. 성공하면 대조 요청과 비교해 두 번 확인합니다.',
    'CORS misconfiguration': 'CORS 설정 오류',
    'Sends foreign, null and look-alike origins and reports those the server trusts, weighing whether credentials are allowed.':
      '외부 출처, null, 비슷하게 생긴 출처를 보내 서버가 신뢰하는지 확인합니다. 자격 증명 허용 여부에 따라 심각도를 정합니다.',
    'SQL injection': 'SQL 인젝션',
    'Error-based (40+ DBMS / ORM error signatures) and boolean-based (true/false pairs, confirmed twice) probes per parameter.':
      '파라미터마다 오류 기반(DBMS·ORM 오류 패턴 40종 이상)과 참/거짓 기반(조건 쌍을 두 번 확인) 점검을 합니다.',
    'Max parameters per endpoint': '엔드포인트당 최대 파라미터 수', 'Boolean-based probes': '참/거짓 기반 점검', 'Compares AND 1=1 / AND 1=2 style pairs against the baseline': 'AND 1=1 / AND 1=2 같은 조건 쌍을 원래 응답과 비교합니다', 'Test cookies': '쿠키도 점검',
    'sqlmapproject/sqlmap on the captured raw request (all parameters, cookies at level ≥ 2): boolean, error, UNION, stacked and time-based techniques with DBMS identification.':
      '수집된 원본 요청에 sqlmap을 실행합니다(모든 파라미터, 레벨 2부터 쿠키 포함). 참/거짓, 오류, UNION, 다중 쿼리, 시간 지연 기법을 쓰고 DBMS를 식별합니다.',
    'Level': '레벨', '1 (default)': '1 (기본)', '2 (+cookies)': '2 (+쿠키)', '3 (+headers)': '3 (+헤더)', 'Risk': '위험도', '1 (safe)': '1 (안전)', '2 (+heavy time-based)': '2 (+무거운 시간 지연)', '3 (+OR-based)': '3 (+OR 기반)',
    'Techniques': '기법', 'B boolean, E error, U union, S stacked, T time, Q inline': 'B 참/거짓, E 오류, U UNION, S 다중 쿼리, T 시간 지연, Q 인라인', 'Skip fingerprinting, e.g. MySQL': '식별 과정을 건너뜁니다. 예: MySQL', 'Per-endpoint timeout (s)': '엔드포인트당 제한 시간(초)',
    'Template injection (SSTI)': '템플릿 인젝션 (SSTI)',
    'Evaluates arithmetic in 10 template syntaxes per parameter and fingerprints the engine (Jinja2 vs Twig, …). Low noise, no OAST needed.':
      '파라미터마다 템플릿 문법 10종으로 산술식을 넣어 계산되는지 보고 엔진(Jinja2, Twig 등)을 식별합니다. 요청이 적고 외부 콜백이 필요 없습니다.',
    'Report template-engine errors': '템플릿 엔진 오류 보고', 'Sends a syntax-breaking polyglot and reports template error messages': '문법을 깨는 문자열을 보내 템플릿 오류 메시지를 보고합니다',
    'vladko312/SSTImap: confirms SSTI across 20+ engines (Jinja2, Twig, FreeMarker, Velocity, ERB, EJS, Pug, …) and reports what it can exploit (code eval, OS command, file read/write).':
      'SSTImap으로 20종 이상의 엔진(Jinja2, Twig, FreeMarker, Velocity, ERB, EJS, Pug 등)에서 SSTI를 확정하고, 코드 실행, OS 명령, 파일 읽기/쓰기 중 무엇이 가능한지 알려줍니다.',
    '1 (fast)': '1 (빠름)', '5 (all contexts)': '5 (모든 문맥)', 'Engine': '엔진', 'Limit to one engine, e.g. jinja2': '엔진 하나로 제한합니다. 예: jinja2',
    'Prototype pollution (server-side)': '프로토타입 오염 (서버 측)',
    'Node.js: __proto__ / constructor.prototype in JSON bodies and query strings, detected via json-spaces indentation and inherited properties in clean follow-up responses. Pollution persists in the target process until restart.':
      'Node.js 대상입니다. JSON 본문과 쿼리 문자열에 __proto__, constructor.prototype을 넣고, 이후 정상 응답의 들여쓰기 변화나 상속된 속성으로 탐지합니다. 오염은 대상 프로세스를 재시작할 때까지 남습니다.',
    'json spaces technique': 'json spaces 기법', "Changes Express's JSON indentation (reset to 0 afterwards)": 'Express의 JSON 들여쓰기를 바꿉니다(끝나면 0으로 되돌림)',
    'Inherited-property technique': '상속 속성 기법', 'Adds a random property that cannot be removed again': '임의 속성을 추가하며, 추가한 속성은 다시 지울 수 없습니다', 'Query-string payloads': '쿼리 문자열 페이로드', '?__proto__[x]=y for qs-style parsers': 'qs 방식 파서용 ?__proto__[x]=y',
    'Blind SSRF / RCE / XXE (out-of-band)': '블라인드 SSRF / RCE / XXE (외부 콜백)',
    'Makes the server contact a unique Burp Collaborator address through URLs, shell commands, JNDI lookups, XML entities and routing headers. Callbacks that arrive hours later are still added to the scan.':
      'URL, 셸 명령, JNDI 조회, XML 엔티티, 라우팅 헤더로 서버가 고유한 Burp Collaborator 주소에 접속하게 만듭니다. 몇 시간 뒤에 온 콜백도 스캔 결과에 추가됩니다.',
    'Headers too': '헤더도 점검', 'Referer, X-Forwarded-Host, True-Client-IP and similar': 'Referer, X-Forwarded-Host, True-Client-IP 등', 'Seconds to wait for callbacks': '콜백 대기 시간(초)',
    'Insecure deserialization': '안전하지 않은 역직렬화',
    'Detects Java / .NET / PHP / pickle / Ruby / node-serialize objects in requests, confirms server-side deserialization with corrupted objects, and tests JSON polymorphic typing (Jackson @class, fastjson @type, Json.NET $type).':
      '요청에서 Java, .NET, PHP, pickle, Ruby, node-serialize 객체를 찾고, 손상된 객체를 보내 서버의 역직렬화 여부를 확인합니다. JSON 다형성 타입(Jackson @class, fastjson @type, Json.NET $type)도 점검합니다.',
    'Send corrupted objects': '손상된 객체 보내기', 'Confirms deserialization through error messages': '오류 메시지로 역직렬화를 확인합니다', 'JSON polymorphic type probes': 'JSON 다형성 타입 점검',
    'ysoserial (Java gadget)': 'ysoserial (Java 가젯)',
    'Generates a Java deserialization gadget with frohoff/ysoserial and replays it where a Java serialized object was observed. Defaults to the URLDNS gadget, which performs only a lookup (no code execution), to confirm the sink.':
      'ysoserial로 Java 역직렬화 가젯을 만들어 Java 직렬화 객체가 관찰된 위치에 보냅니다. 기본값인 URLDNS 가젯은 코드 실행 없이 조회만 하여 취약 지점을 확인합니다.',
    'Gadget chain': '가젯 체인', 'ysoserial payload name; URLDNS only performs a lookup': 'ysoserial 페이로드 이름. URLDNS는 조회만 합니다', 'Gadget argument': '가젯 인자', 'For URLDNS, a loopback URL (no DNS, no code execution)': 'URLDNS에는 루프백 URL을 씁니다(DNS 조회와 코드 실행 없음)',
    'Restrict to the non-executing URLDNS gadget': '코드를 실행하지 않는 URLDNS 가젯만 허용', 'Safety guard: refuse code-execution gadgets unless unticked': '안전장치입니다. 체크를 풀어야 코드 실행 가젯을 쓸 수 있습니다',
    'Race condition': '경쟁 상태',
    'Sends the captured state-changing request several times at the same moment, then once more. A limit exists if the last one is refused; it can be raced if more than one of the first got through. The action is really carried out, so pick endpoints where that is acceptable.':
      '상태를 바꾸는 요청을 동시에 여러 번 보낸 뒤 한 번 더 보냅니다. 마지막 요청이 거부되면 제한이 있다는 뜻이고, 동시 요청이 둘 이상 통과했다면 경쟁 상태가 가능합니다. 동작이 실제로 실행되므로 그래도 괜찮은 엔드포인트만 고르세요.',
    'Requests at once': '동시 요청 수',
    'Hidden parameters': '숨은 파라미터',
    "Tries parameter names from a word list, from sibling endpoints and from the target's own scripts, many per request, and narrows down those that change the response.":
      '단어 목록, 이웃 엔드포인트, 대상의 스크립트에서 얻은 파라미터 이름을 한 요청에 여러 개씩 넣어 보고, 응답을 바꾸는 이름을 좁혀 갑니다.',
    'Max names per endpoint': '엔드포인트당 최대 이름 수',
    'Framework exposure & fingerprint': '프레임워크 노출과 식별',
    'Fingerprints Spring, Express, Django, Laravel, Rails, ASP.NET, … per origin, then probes 25 framework-specific debug / management / metadata endpoints and verbose error pages (soft-404 aware). Runs once per origin.':
      '출처별로 Spring, Express, Django, Laravel, Rails, ASP.NET 등을 식별한 뒤 디버그, 관리, 메타데이터 경로 25개와 상세 오류 페이지를 확인합니다(가짜 404 구분). 출처마다 한 번 실행합니다.',
    'Probe well-known endpoints': '알려진 경로 확인', 'Provoke verbose errors': '상세 오류 유도', 'Sends malformed JSON to JSON endpoints and requests a random path': 'JSON 엔드포인트에 잘못된 JSON을 보내고 임의 경로를 요청합니다',
    'Nuclei templates': 'Nuclei 템플릿',
    'ProjectDiscovery nuclei templates: CVEs, misconfigurations and exposures for the selected URLs or their origins. Can pick template tags from the technology fingerprint (Spring, PHP, Express, …).':
      'ProjectDiscovery의 nuclei 템플릿으로 선택한 URL이나 출처의 CVE, 설정 오류, 노출을 점검합니다. 식별된 기술(Spring, PHP, Express 등)에 맞춰 템플릿 태그를 고를 수 있습니다.',
    'Severities': '심각도', 'Use fingerprinted technologies as tags': '식별된 기술을 태그로 사용', 'Adds tags such as springboot, php, express from the passive fingerprint': '수동 식별 결과에서 springboot, php, express 같은 태그를 추가합니다',
    'Comma separated, e.g. cve,exposure': '쉼표로 구분합니다. 예: cve,exposure', 'Templates path': '템플릿 경로', 'File or folder; empty = default templates': '파일 또는 폴더. 비우면 기본 템플릿을 씁니다',
    'Scan origins only': '출처만 스캔', 'One URL per host instead of every endpoint URL': '모든 엔드포인트 URL 대신 호스트마다 URL 하나만 스캔합니다', 'Rate limit (req/s, 0 = default)': '요청 속도 제한 (초당, 0 = 기본값)',
    'nuclei is not installed — Settings → Tools → Install, or set its path': 'nuclei가 설치되어 있지 않습니다. 설정 → 도구에서 설치하거나 경로를 지정하세요.',
    'sqlmap is not installed — Settings → Tools → Install': 'sqlmap이 설치되어 있지 않습니다.' + INSTALL, 'SSTImap is not installed — Settings → Tools → Install': 'SSTImap이 설치되어 있지 않습니다.' + INSTALL,
    'ysoserial-all.jar is not installed — Settings → Tools → Install': 'ysoserial-all.jar가 설치되어 있지 않습니다.' + INSTALL,
    'Python interpreter not found — set it in Settings': 'Python을 찾지 못했습니다. 설정에서 경로를 지정하세요.', 'Java launcher not found — set the Java path in Settings': 'Java를 찾지 못했습니다. 설정에서 경로를 지정하세요.',
    'No applicable endpoint among the selected targets': '선택한 대상 중 이 점검을 적용할 엔드포인트가 없습니다',

    // scanner view
    '{a}/{b} applicable': '{a}/{b} 적용 가능', '{n} session(s)': '세션 {n}개', 'Manage sessions': '세션 관리', 'skipped': '건너뜀', 'pending': '대기',
    'certain': '확실', 'firm': '유력', 'tentative': '추정', 'confidence': '확신도', 'Evidence': '근거', 'Fuzz this endpoint': '이 엔드포인트 퍼징',
    'Sessions (auth contexts for IDOR replay)': '세션 (IDOR 재전송에 쓸 인증 정보)', 'e.g. bob (user)': '예: bob (일반 사용자)', 'Privilege': '권한', 'Auth headers (one per line)': '인증 헤더 (한 줄에 하나)', 'Add session': '세션 추가', 'Update session': '세션 수정', 'New': '새로 만들기',
    'The built-in anonymous session strips auth headers and session cookies. Owner = the captured request unless chosen in the IDOR options.': '내장된 anonymous 세션은 인증 헤더와 세션 쿠키를 뺍니다. IDOR 옵션에서 따로 고르지 않으면 수집된 요청을 소유자로 봅니다.',
    'no credentials': '자격 증명 없음', 'edit': '수정', 'delete': '삭제', 'Give the session a name': '세션 이름을 입력하세요', 'Session saved': '세션을 저장했습니다',
    'Weakness (CWE)': '약점 분류 (CWE)', 'Evidence reference': '근거 요청', 'Proven': '증명 여부', 'no — read in the code, not exercised': '아니요. 코드에서 읽었고 실행해 보지는 않았습니다', 'Format': '형식', 'Technologies': '기술', 'HMAC secret': 'HMAC 비밀키', 'Reference': '참고 자료', 'Endpoints with it': '발견된 엔드포인트 수', 'Gadget': '가젯', 'Verdict': '판정',

    // findings
    'The resource is refused normally but served when the request is written differently, so the rule and the application disagree about what is requested. Confirmed twice.': '평소에는 거부되는 리소스가 요청을 다르게 쓰면 제공됩니다. 접근 규칙과 애플리케이션이 요청 대상을 서로 다르게 해석한다는 뜻입니다. 두 번 확인했습니다.',
    'Enforce authorization in the application itself, on the normalised path, and ignore rewrite and address headers from clients.': '정규화한 경로를 기준으로 애플리케이션 안에서 권한을 검사하고, 클라이언트가 보낸 URL 재작성 헤더와 주소 헤더는 무시하세요.',
    'CORS trusts any origin': 'CORS가 모든 출처를 신뢰함', 'CORS trusts the null origin (sandboxed frames, local files)': 'CORS가 null 출처를 신뢰함 (샌드박스 프레임, 로컬 파일)', "CORS trusts origins that merely start with the site's name": 'CORS가 사이트 이름으로 시작하기만 하는 출처를 신뢰함', "CORS trusts origins that merely end with the site's name": 'CORS가 사이트 이름으로 끝나기만 하는 출처를 신뢰함',
    "A page on such an origin can read this response with the visitor's cookies. Whether a browser sends the cookie cross-site also depends on its SameSite attribute.": '이런 출처의 페이지가 방문자의 쿠키로 이 응답을 읽을 수 있습니다. 브라우저가 다른 사이트에서 쿠키를 보내는지는 SameSite 속성에도 달려 있습니다.',
    "Responses can be read cross-origin, but only without the visitor's cookies.": '다른 출처에서 응답을 읽을 수 있지만, 방문자의 쿠키 없이만 가능합니다.', 'Compare the Origin with an exact list of trusted origins and never reflect it.': 'Origin을 신뢰하는 출처의 정확한 목록과 비교하고, 받은 값을 그대로 돌려주지 마세요.',
    'Do not deserialize client-controlled data; use JSON with explicit DTOs, or sign and verify the blob and apply a class allow-list (e.g. ObjectInputFilter).': '클라이언트가 바꿀 수 있는 데이터를 역직렬화하지 마세요. 명시적 DTO를 쓰는 JSON으로 바꾸거나, 데이터를 서명·검증하고 클래스 허용 목록(예: ObjectInputFilter)을 적용하세요.',
    'Stop deserializing client-controlled data. If unavoidable, sign the payload (HMAC) and verify before deserializing, and restrict classes with an allow-list (ObjectInputFilter / SerializationBinder / allowed_classes).': '클라이언트가 바꿀 수 있는 데이터의 역직렬화를 중단하세요. 피할 수 없다면 HMAC으로 서명해 먼저 검증하고, 허용 목록(ObjectInputFilter / SerializationBinder / allowed_classes)으로 클래스를 제한하세요.',
    'Disable default / polymorphic typing (Jackson activateDefaultTyping, fastjson autoType, Json.NET TypeNameHandling) or restrict it to an allow-list of DTO types.': '기본 타입 지정과 다형성 타입(Jackson activateDefaultTyping, fastjson autoType, Json.NET TypeNameHandling)을 끄거나 DTO 타입 허용 목록으로 제한하세요.',
    'Detected from captured headers, cookies and bodies. The Nuclei check can use these as tags.': '수집된 헤더, 쿠키, 본문에서 식별했습니다. Nuclei 점검에서 태그로 쓸 수 있습니다.',
    'Disable or restrict debug / management endpoints in production (bind to localhost, require authentication, or remove them from the deployment).': '운영 환경에서는 디버그·관리 엔드포인트를 끄거나 제한하세요(localhost에만 바인딩, 인증 요구, 배포에서 제거).',
    'Framework debug mode enabled': '프레임워크 디버그 모드 켜짐', "Error pages show the framework's debug view (settings, routes, source excerpts).": '오류 페이지에 프레임워크의 디버그 화면(설정, 라우트, 소스 일부)이 나옵니다.', 'Disable debug mode in production.': '운영 환경에서는 디버그 모드를 끄세요.',
    'Stack trace disclosed on malformed input': '잘못된 입력에 스택 트레이스 노출', 'Malformed JSON produced an error page with a stack trace, revealing framework, library versions and code paths.': '잘못된 JSON을 보내자 스택 트레이스가 담긴 오류 페이지가 나와 프레임워크, 라이브러리 버전, 코드 경로가 드러납니다.', 'Return generic error messages; log details server-side only.': '일반적인 오류 메시지만 돌려주고 자세한 내용은 서버 로그에만 남기세요.',
    'The application reacts to a parameter that normal traffic does not use. Unknown names have no such effect. Test it for the class its name suggests.': '평소 통신에는 없는 파라미터에 애플리케이션이 반응합니다. 모르는 이름을 넣으면 이런 변화가 없습니다. 이름이 암시하는 유형의 취약점을 시험해 보세요.',
    'The application reacts to a parameter that normal traffic does not use. Unknown names have no such effect. Test it for the class its name suggests: it may switch on debugging, change roles or prices, or take a URL or file name.': '평소 통신에는 없는 파라미터에 애플리케이션이 반응합니다. 모르는 이름을 넣으면 이런 변화가 없습니다. 디버그를 켜거나, 권한·가격을 바꾸거나, URL·파일 이름을 받는 파라미터일 수 있으니 이름이 암시하는 유형을 시험해 보세요.',
    'Ignore parameters that are not meant for this client, and authorize those that are.': '이 클라이언트용이 아닌 파라미터는 무시하고, 허용하는 파라미터는 권한을 검사하세요.', 'redirect target changed': '리다이렉트 대상이 바뀜', 'the value is reflected in the response': '값이 응답에 그대로 나옴',
    "IDOR: another user's resource returned": 'IDOR: 다른 사용자의 리소스가 반환됨', 'Swapped resource id accepted': '바꾼 리소스 ID가 받아들여짐', 'Enforce object-level authorization on the server for every request (check that the caller owns or may access the resource), and role checks for privileged operations.': '모든 요청에서 서버가 객체 단위 권한(호출자가 리소스를 소유하거나 접근할 수 있는지)을 검사하고, 권한이 필요한 작업에는 역할 검사를 적용하세요.',
    "Lower-privileged session received the owner's response": '낮은 권한의 세션이 소유자의 응답을 받았습니다', "Another account at the same privilege received the owner's response (horizontal IDOR?)": '같은 권한의 다른 계정이 소유자의 응답을 받았습니다(수평 IDOR 의심)', 'Succeeded with a different body — review manually': '다른 내용으로 성공했습니다. 직접 확인하세요', 'Swapped id was accepted (2xx) — ownership of the id is unknown; verify manually': '바꾼 ID가 받아들여졌습니다(2xx). ID의 소유자를 알 수 없으니 직접 확인하세요',
    'Weak JWT HMAC secret': '약한 JWT HMAC 비밀키', "The token's HMAC secret is in a dictionary of common secrets, so anyone can forge tokens with arbitrary claims (other users, admin roles). Use the JWT tool to re-sign modified claims.": '토큰의 HMAC 비밀키가 흔한 비밀키 사전에 있습니다. 누구나 원하는 클레임(다른 사용자, 관리자 역할)으로 토큰을 위조할 수 있습니다. JWT 도구로 바꾼 클레임을 다시 서명해 보세요.', 'Use a long random secret (≥ 256 bits) from a secret store, or switch to asymmetric signing; rotate the key.': '비밀 저장소에서 만든 긴 무작위 비밀키(256비트 이상)를 쓰거나 비대칭 서명으로 바꾸고, 키를 교체하세요.',
    'JWT without expiration': '만료 시간이 없는 JWT', 'The token has no exp claim and stays valid until the signing key changes.': '토큰에 exp 클레임이 없어 서명 키가 바뀔 때까지 유효합니다.', 'Issue short-lived tokens with an exp claim and use refresh tokens.': 'exp 클레임이 있는 짧은 수명의 토큰을 발급하고 갱신 토큰을 쓰세요.',
    'Unsigned JWT (alg=none) used by the client': '클라이언트가 서명 없는 JWT(alg=none) 사용', 'The application itself issues unsigned tokens.': '애플리케이션이 서명 없는 토큰을 직접 발급합니다.', 'Always sign tokens and reject alg=none.': '토큰에 항상 서명하고 alg=none을 거부하세요.',
    'JWT signature is not verified': 'JWT 서명을 검증하지 않음', 'The server decodes the token without verifying its signature, so any claim (user id, role) can be forged.': '서버가 서명을 검증하지 않고 토큰을 해석하므로 사용자 ID나 역할 같은 클레임을 위조할 수 있습니다.', 'Verify the signature with a fixed algorithm allow-list before trusting any claim.': '클레임을 믿기 전에 고정된 알고리즘 허용 목록으로 서명을 검증하세요.',
    'JWT alg=none accepted': 'JWT alg=none 허용', 'The verifier trusts the alg header and accepts unsigned tokens, so any claim can be forged.': '검증기가 alg 헤더를 믿고 서명 없는 토큰을 받아들여 모든 클레임을 위조할 수 있습니다.', 'Pin the expected algorithm(s) on the server and reject none.': '서버에서 허용할 알고리즘을 고정하고 none을 거부하세요.',
    'Expired JWT accepted': '만료된 JWT 허용', 'The exp claim is not enforced, so stolen tokens never expire.': 'exp 클레임을 검사하지 않아 탈취된 토큰이 만료되지 않습니다.', 'Validate exp (and nbf) on every request with a small clock skew.': '모든 요청에서 작은 시간 오차만 허용하며 exp(와 nbf)를 검사하세요.',
    'Allow only known destinations, resolve and check the address before connecting, and block internal ranges.': '알려진 목적지만 허용하고, 접속 전에 주소를 확인하며, 내부 대역을 차단하세요.', 'Do not pass input to a shell; call programs with an argument list.': '입력을 셸에 넘기지 말고 인자 목록으로 프로그램을 호출하세요.', 'Update Log4j and disable message lookups.': 'Log4j를 업데이트하고 메시지 조회 기능을 끄세요.',
    'Disable DOCTYPE declarations and external entities in the XML parser.': 'XML 파서에서 DOCTYPE 선언과 외부 엔티티를 끄세요.', 'Do not derive addresses from request headers.': '요청 헤더에서 접속 주소를 만들지 마세요.',
    'Use safe merge functions that skip __proto__, constructor and prototype keys, create objects with Object.create(null), or freeze Object.prototype.': '__proto__, constructor, prototype 키를 건너뛰는 안전한 병합 함수를 쓰거나, Object.create(null)로 객체를 만들거나, Object.prototype을 고정하세요.', 'Use safe merge functions that skip __proto__, constructor and prototype keys, or Object.create(null).': '__proto__, constructor, prototype 키를 건너뛰는 안전한 병합 함수나 Object.create(null)을 쓰세요.',
    'The property was written to Object.prototype and is now inherited by every object, so it shows up in a response to an unmodified request. The property persists until the server restarts.': '속성이 Object.prototype에 기록되어 모든 객체가 상속하므로, 바꾸지 않은 요청의 응답에도 나타납니다. 이 속성은 서버를 재시작할 때까지 남습니다.',
    'Prototype pollution via query string': '쿼리 문자열을 통한 프로토타입 오염', 'The query-string parser accepted bracket notation into Object.prototype.': '쿼리 문자열 파서가 대괄호 표기를 Object.prototype에 반영했습니다.', 'Configure the query parser to reject prototype keys (e.g. qs allowPrototypes: false) and use safe merges.': '쿼리 파서가 프로토타입 키를 거부하도록 설정하고(예: qs allowPrototypes: false) 안전한 병합을 쓰세요.',
    'Later requests are refused, so there is a limit, but simultaneous requests passed it together. Check the resulting state (balance, uses, votes) to prove the effect.': '이후 요청은 거부되므로 제한이 있지만, 동시에 보낸 요청은 함께 통과했습니다. 결과 상태(잔액, 사용 횟수, 투표 수)를 확인해 영향을 증명하세요.', 'Check and update in one atomic step: a database constraint, a conditional update, or a lock.': '데이터베이스 제약 조건, 조건부 갱신, 잠금으로 확인과 갱신을 한 번에 처리하세요.',
    'SQL injection (error-based)': 'SQL 인젝션 (오류 기반)', 'SQL injection (boolean-based)': 'SQL 인젝션 (참/거짓 기반)', 'SQL injection confirmed by sqlmap': 'sqlmap이 확정한 SQL 인젝션',
    'Use parameterised queries / prepared statements; never concatenate input into SQL. Hide database errors from clients.': '파라미터화된 쿼리나 준비된 문장을 쓰고 입력을 SQL에 이어 붙이지 마세요. 데이터베이스 오류는 클라이언트에 보이지 않게 하세요.', 'Use parameterised queries / prepared statements; never concatenate input into SQL.': '파라미터화된 쿼리나 준비된 문장을 쓰고 입력을 SQL에 이어 붙이지 마세요.',
    'The response follows the truth value of injected SQL conditions, confirmed twice. The value is interpreted as SQL.': '주입한 SQL 조건의 참/거짓에 따라 응답이 달라지는 것을 두 번 확인했습니다. 값이 SQL로 해석됩니다.',
    'Never build templates from user input. Pass data as template variables, or render user templates in a sandboxed engine.': '사용자 입력으로 템플릿을 만들지 마세요. 데이터는 템플릿 변수로 넘기고, 사용자 템플릿은 샌드박스 엔진에서 렌더링하세요.', 'Never build templates from user input; pass data as template variables.': '사용자 입력으로 템플릿을 만들지 말고 데이터를 템플릿 변수로 넘기세요.', 'Do not concatenate user input into templates.': '사용자 입력을 템플릿에 이어 붙이지 마세요.',
    'Template engine error triggered by input': '입력이 템플릿 엔진 오류를 일으킴', 'A template-syntax polyglot produced a template engine error, so the parameter probably reaches a template. Confirm with the arithmetic probes or SSTImap.': '템플릿 문법 문자열이 템플릿 엔진 오류를 일으켰습니다. 파라미터가 템플릿에 들어갈 가능성이 높으니 산술식 점검이나 SSTImap으로 확인하세요.',
    'Java deserialization sink confirmed with ysoserial gadget': 'ysoserial 가젯으로 Java 역직렬화 지점 확인', 'Java serialized endpoint reacts to a ysoserial gadget': 'Java 직렬화 엔드포인트가 ysoserial 가젯에 반응',
    'Do not deserialize client-controlled data. If unavoidable, apply an allow-list (ObjectInputFilter), sign and verify the blob, or migrate to a data-only format (JSON) with explicit DTOs.': '클라이언트가 바꿀 수 있는 데이터를 역직렬화하지 마세요. 피할 수 없다면 허용 목록(ObjectInputFilter)을 적용하고 데이터를 서명·검증하거나, 명시적 DTO를 쓰는 JSON 같은 데이터 전용 형식으로 옮기세요.',

    // framework probes
    'Spring Boot Actuator index exposed': 'Spring Boot Actuator 목록 노출', 'Spring Boot Actuator /env exposed': 'Spring Boot Actuator /env 노출', 'Spring Boot Actuator /mappings exposed': 'Spring Boot Actuator /mappings 노출', 'Spring Boot Actuator /configprops exposed': 'Spring Boot Actuator /configprops 노출',
    'Jolokia JMX bridge exposed': 'Jolokia JMX 브리지 노출', 'Git repository exposed (.git)': 'Git 저장소 노출 (.git)', 'Environment file exposed (.env)': '환경 파일 노출 (.env)', 'GraphQL introspection enabled': 'GraphQL 인트로스펙션 켜짐', 'OpenAPI specification exposed': 'OpenAPI 명세 노출', 'Swagger specification exposed': 'Swagger 명세 노출',
    'Werkzeug debug console exposed': 'Werkzeug 디버그 콘솔 노출', 'Laravel Ignition exposed': 'Laravel Ignition 노출', 'ELMAH error log exposed': 'ELMAH 오류 로그 노출', 'ASP.NET trace.axd exposed': 'ASP.NET trace.axd 노출', 'phpinfo() exposed': 'phpinfo() 노출', 'Apache server-status exposed': 'Apache server-status 노출', 'Rails info page exposed': 'Rails 정보 페이지 노출',
    'Go pprof exposed': 'Go pprof 노출', 'H2 database console exposed': 'H2 데이터베이스 콘솔 노출', 'WordPress user enumeration': 'WordPress 사용자 목록 노출', 'Prometheus metrics exposed': 'Prometheus 지표 노출', '.DS_Store exposed': '.DS_Store 노출',
    'The actuator index lists management endpoints (env, heapdump, mappings, …).': 'Actuator 목록에 관리 엔드포인트(env, heapdump, mappings 등)가 나옵니다.', 'Environment and configuration properties are readable; secrets are often only partially masked and env can sometimes be modified.': '환경 변수와 설정 속성을 읽을 수 있습니다. 비밀 값이 일부만 가려지는 경우가 많고 env를 수정할 수 있을 때도 있습니다.',
    'All request mappings (including hidden endpoints) are listed.': '숨은 엔드포인트를 포함한 모든 요청 매핑이 나옵니다.', 'Configuration properties are readable.': '설정 속성을 읽을 수 있습니다.', 'JMX over HTTP often allows reading secrets and executing MBean operations.': 'HTTP로 노출된 JMX에서는 비밀 값을 읽거나 MBean 작업을 실행할 수 있는 경우가 많습니다.',
    'The .git directory is served; source code and history (including secrets) can be downloaded with git-dumper.': '.git 디렉터리가 제공됩니다. git-dumper로 비밀 값을 포함한 소스 코드와 이력을 내려받을 수 있습니다.', 'The .env file with application secrets is served.': '애플리케이션 비밀 값이 담긴 .env 파일이 제공됩니다.',
    'The full schema (types, queries, mutations) can be dumped; use it to find hidden or unprotected operations.': '전체 스키마(타입, 쿼리, 뮤테이션)를 뽑을 수 있습니다. 숨겨졌거나 보호되지 않은 작업을 찾는 데 활용하세요.', 'The full schema (types, queries, mutations) can be dumped.': '전체 스키마(타입, 쿼리, 뮤테이션)를 뽑을 수 있습니다.', 'Import it to discover endpoints that were not browsed.': '가져와서 아직 방문하지 않은 엔드포인트를 찾아보세요.',
    'The interactive debugger allows Python code execution (PIN may be derivable).': '대화형 디버거로 Python 코드를 실행할 수 있습니다(PIN을 유추할 수 있는 경우가 있음).', 'Debug mode with Ignition (CVE-2021-3129 allows RCE on vulnerable versions).': 'Ignition이 있는 디버그 모드입니다(취약한 버전은 CVE-2021-3129로 원격 코드 실행 가능).', 'Error logs frequently contain session cookies and stack traces.': '오류 로그에는 세션 쿠키와 스택 트레이스가 자주 들어 있습니다.', 'Request traces with headers and session data are readable.': '헤더와 세션 데이터가 담긴 요청 추적을 읽을 수 있습니다.',
    'Full PHP configuration, paths and environment variables are disclosed.': 'PHP 전체 설정, 경로, 환경 변수가 드러납니다.', 'Live requests (URLs, client IPs) are disclosed.': '실시간 요청(URL, 클라이언트 IP)이 드러납니다.', 'Development info page is reachable.': '개발용 정보 페이지에 접근할 수 있습니다.', 'Profiling endpoints leak memory contents and can be abused for DoS.': '프로파일링 엔드포인트에서 메모리 내용이 새고 서비스 거부에 악용될 수 있습니다.', 'The H2 web console can lead to RCE via JDBC URLs.': 'H2 웹 콘솔은 JDBC URL을 통해 원격 코드 실행으로 이어질 수 있습니다.',
    'Usernames are listed by the REST API.': 'REST API가 사용자 이름을 나열합니다.', 'Internal metrics are public.': '내부 지표가 공개되어 있습니다.', 'Directory listing of the web root can be reconstructed.': '웹 루트의 디렉터리 목록을 복원할 수 있습니다.',

    // fuzzer
    'Numeric ids 0-1000 plus boundary values': '숫자 ID 0~1000과 경계값', 'Common usernames / account names': '흔한 사용자 이름과 계정 이름', 'Type-confusion and edge values (null, -1, arrays, …)': '타입 혼동과 극단값 (null, -1, 배열 등)',
    'SQL syntax breakers and true/false condition pairs': 'SQL 문법을 깨는 문자와 참/거짓 조건 쌍', 'Time-based SQL injection (4 s delays)': '시간 지연 기반 SQL 인젝션 (4초 지연)', 'NoSQL operator and expression injection': 'NoSQL 연산자와 표현식 인젝션', 'Template expressions that evaluate an arithmetic marker': '산술식이 계산되는지 보는 템플릿 표현식', 'HTML / attribute breakout reflected unencoded': 'HTML이나 속성을 벗어나 인코딩 없이 반사되는지 확인',
    'Shell metacharacters that echo a computed marker': '계산한 표식을 출력하게 하는 셸 특수문자', 'Path traversal to well-known system files': '알려진 시스템 파일을 노린 경로 탐색', 'Internal and cloud metadata URLs': '내부 주소와 클라우드 메타데이터 URL', 'Open redirect targets': '오픈 리다이렉트 대상 주소', 'Header injection through CR LF': 'CR LF를 이용한 헤더 인젝션', 'LDAP filter breakers': 'LDAP 필터를 깨는 문자', 'Neighbouring ids and ids seen in other sessions': '인접한 ID와 다른 세션에서 본 ID', 'Type confusion, boundaries and oversized values': '타입 혼동, 경계값, 지나치게 큰 값',
    '{n} payloads': '페이로드 {n}개', 'points': '지점', 'Showing the first {a} of {b}; narrow the search to see the rest.': '{b}개 중 처음 {a}개만 표시합니다. 나머지는 검색으로 좁혀 보세요.', 'Routing via Burp': 'Burp를 거쳐 전송', 'Proxy routing disabled': '프록시 전송 꺼짐', 'range(a,b[,step]) · list(…) · format("fmt", expr) · wordlist(ids)': 'range(시작,끝[,간격]) · list(…) · format("형식", 식) · wordlist(ids)',
    'reflected-html': 'HTML로 반사됨', 'reflected': '반사됨', 'sql-error': 'SQL 오류', 'template-error': '템플릿 오류', 'deserialization-error': '역직렬화 오류', 'stack-trace': '스택 트레이스', 'open-redirect': '오픈 리다이렉트', 'slow': '응답 지연', 'server-error': '서버 오류', 'status-change': '상태 코드 변화', 'other-object': '다른 객체', 'rare-response': '드문 응답', 'boolean-diff': '참/거짓 차이', 'cross-session': '다른 세션의 ID',
    'the id belongs to another captured session': '다른 수집 세션에 속한 ID입니다', 'ffuf is not installed; using the built-in engine.': 'ffuf가 설치되어 있지 않아 내장 엔진을 사용합니다.', 'None of the selected insertion points exist on this endpoint': '선택한 삽입 지점이 이 엔드포인트에 없습니다', 'No payload applies to the selected insertion points': '선택한 삽입 지점에 맞는 페이로드가 없습니다',
    'ffuf returned no responses (all filtered, or the target was unreachable).': 'ffuf가 응답을 돌려주지 않았습니다(모두 걸러졌거나 대상에 연결하지 못함).', 'Most responses are gateway errors (502/503/504) — the proxy could not reach the target.': '응답 대부분이 게이트웨이 오류(502/503/504)입니다. 프록시가 대상에 연결하지 못했습니다.', "No responses matched the match rules — use 'Show all' to inspect every response.": '매치 규칙에 맞는 응답이 없습니다. "전체 표시"로 모든 응답을 확인하세요.', 'No responses': '응답 없음',
    'Select at least one check': '점검을 하나 이상 고르세요', 'Smart payloads run in sniper mode (one point at a time)': '스마트 페이로드는 스나이퍼 모드(한 번에 한 지점)로 실행됩니다', 'Smart payloads depend on the insertion point; preview them on a target': '스마트 페이로드는 삽입 지점에 따라 달라집니다. 대상을 골라 미리 보세요', 'Payload list is empty': '페이로드 목록이 비어 있습니다', 'No matching endpoints': '해당하는 엔드포인트가 없습니다',

    'Expression': '표현식', 'Expressions (one per line)': '표현식 (한 줄에 하나)', 'Request': '요청',
    '{what} copied': '{what} 복사됨', 'Clipboard unavailable — select and copy manually': '클립보드를 쓸 수 없습니다. 직접 선택해 복사하세요',

    // job states
    '{n}s ago': '{n}초 전', '{n}m ago': '{n}분 전', '{n}h ago': '{n}시간 전', 'sniper': '스나이퍼', 'clusterbomb': '클러스터 폭탄', 'pitchfork': '피치포크',
    'queued': '대기 중', 'done': '완료', 'failed': '실패', 'cancelled': '취소됨',

    // code leads
    'HTML written into the page': '페이지에 HTML을 직접 삽입', 'Framework escaping switched off': '프레임워크의 이스케이프 해제', 'jQuery HTML sink': 'jQuery로 HTML 삽입', 'Code built from strings': '문자열로 코드 실행', 'Navigation from script': '스크립트로 페이지 이동', 'postMessage to any origin': '모든 출처로 postMessage 전송', 'Message handler without an origin check nearby': '주변에 출처 확인이 없는 메시지 처리기',
    'SQL statement built from strings': '문자열을 이어 붙인 SQL 문', 'Raw query helper': '원시 쿼리 함수', 'Operating system command': '운영체제 명령 실행', 'Unsafe deserialization': '안전하지 않은 역직렬화', 'Template built from input': '입력으로 만든 템플릿', 'File path from input': '입력으로 정하는 파일 경로', 'Server-side request to a given URL': '입력받은 URL로 서버가 요청', 'Redirect to a given URL': '입력받은 URL로 리다이렉트', 'Output without escaping': '이스케이프 없는 출력',
    'Request validation switched off': '요청 검증 해제', 'Mass assignment': '대량 할당', 'XML parser that may load external entities': '외부 엔티티를 읽을 수 있는 XML 파서', 'Endpoint open to everyone': '누구나 접근할 수 있는 엔드포인트', 'Wide-open CORS': '모든 출처를 허용하는 CORS', 'Token or certificate check switched off': '토큰 또는 인증서 검사 해제', 'Debug mode': '디버그 모드', 'Weak randomness or hash near a secret': '비밀 값 근처의 약한 난수 또는 해시',
    'Access decision in the code': '코드 안의 권한 판단', 'Telling comment': '눈여겨볼 주석', 'Source map': '소스맵', 'Another host': '다른 호스트', 'Private key': '개인 키', 'AWS access key': 'AWS 액세스 키', 'GitHub token': 'GitHub 토큰', 'Slack token': 'Slack 토큰', 'Slack webhook': 'Slack 웹훅', 'Stripe secret key': 'Stripe 비밀키', 'AI provider key': 'AI 서비스 키', 'SendGrid key': 'SendGrid 키', 'npm token': 'npm 토큰', 'Google API key': 'Google API 키', 'JSON Web Token': 'JWT', 'Credentials in a URL': 'URL에 들어 있는 자격 증명',

    // highlighted code
    'Code unit': '코드 단위', '{n} detection(s)': '탐지 {n}건', '{n} detection(s) in this file': '이 파일의 탐지 {n}건', 'Nothing was detected here.': '여기서는 탐지된 것이 없습니다.', '{n} lines folded': '{n}줄 접힘', '{n} more lines': '{n}줄 더 보기', 'Unfold': '펼치기', 'Unfold all': '모두 펼치기', 'Previous detection': '이전 탐지', 'Next detection': '다음 탐지', 'Show the code': '근거 코드 보기', 'Detected line': '탐지된 줄', 'All detections in this file': '이 파일의 모든 탐지',
    'The file has changed or is no longer loaded. This is the code at the time of the detection.': '파일이 바뀌었거나 더 이상 불러와 있지 않아, 탐지 당시의 코드를 보여줍니다.', 'Unknown file': '파일을 찾을 수 없습니다. 이번 세션에서 아직 수집되지 않았을 수 있습니다.', 'The code of this unit has changed': '이 단위의 코드가 바뀌었습니다'
  });

  var each = function (t) { return OB.tx(t); };
  OB.PATTERNS = {
    ko: [
      [/^(\d+) checks · (\d+) endpoint\(s\)$/, '검사 $1개 · 엔드포인트 $2개'],
      [/^(.+) · (\d+) endpoint\(s\)$/, function (m) { return each(m[1]) + ' · 엔드포인트 ' + m[2] + '개'; }],
      [/^(.+), URL data nearby$/, function (m) { return each(m[1]) + ' (주변에 URL 입력 있음)'; }],
      [/^Value named (.+)$/, '이름이 $1인 값'],
      [/^Access rule bypassed \((.+)\)$/, function (m) { return '접근 규칙 우회 (' + ({ 'trailing slash': '끝에 슬래시', 'double slash': '이중 슬래시', 'matrix parameter': '매트릭스 파라미터', 'trailing %20': '끝에 %20', 'trailing %09': '끝에 %09', 'trailing ?': '끝에 ?', 'upper case': '대문자', 'encoded letter': '문자 인코딩' }[m[1]] || m[1]) + ')'; }],
      [/^normal request: (\d+), modified request: (\d+) with (\d+) characters$/, '원래 요청: $1, 바꾼 요청: $2 ($3자)'],
      [/^(PHP serialize\(\)|node-serialize function|YAML language tag|Java serialized object|\.NET [\w /]+|Python pickle \(.+\)|Ruby Marshal) in request$/, '요청에 $1 포함'],
      [/^The client sends a serialized (.+?) object\. If the server deserializes it without an allow-list.*$/, '클라이언트가 직렬화된 $1 객체를 보냅니다. 서버가 허용 목록 없이 역직렬화하면 가젯 체인(ysoserial, ysoserial.net, PHPGGC, pickle __reduce__)으로 원격 코드 실행이 가능할 수 있습니다. 손상된 객체로는 알아볼 수 있는 오류가 나오지 않았으니 직접 확인하세요.'],
      [/^Server deserializes client-supplied (.+) objects$/, '서버가 클라이언트가 보낸 $1 객체를 역직렬화함'],
      [/^A corrupted (.+) \((.+)\) made the server raise a deserialization error.*$/, '손상된 $1($2) 때문에 서버에서 역직렬화 오류가 났습니다. 값이 서버에서 역직렬화된다는 뜻이며, 클래스패스에 맞는 가젯 체인이 있으면 원격 코드 실행이 됩니다.'],
      [/^Polymorphic JSON deserialization \((.+)\)$/, '다형성 JSON 역직렬화 ($1)'],
      [/^The JSON parser tried to resolve the class named in "(.+?)".*$/, 'JSON 파서가 "$1"에 적힌 클래스를 불러오려 했습니다. 공격자가 고른 타입의 객체가 만들어지며, 알려진 가젯 타입(JNDI, 템플릿 클래스)으로 원격 코드 실행까지 이어질 수 있습니다.'],
      [/^Technology fingerprint: (.+)$/, '식별된 기술: $1'],
      [/^Hidden parameter “(.+)”$/, '숨은 파라미터 “$1”'],
      [/^status (\d+) → (\d+)$/, '상태 코드 $1 → $2'],
      [/^different content \(similarity (.+)\)$/, '내용이 다름 (유사도 $1)'],
      [/^Privilege escalation: (.+) gets the owner's response$/, '권한 상승: $1 세션이 소유자의 응답을 받음'],
      [/^IDOR: (.+) gets the owner's response$/, 'IDOR: $1 세션이 소유자의 응답을 받음'],
      [/^(.+) succeeded with a different response$/, '$1 세션이 다른 응답으로 성공함'],
      [/^owner (\d+) · test (\d+) · similarity (.+)$/, '소유자 $1 · 시험 $2 · 유사도 $3'],
      [/^Resource id observed in another session \((.+)\) was returned to this session$/, '다른 세션($1)에서 본 리소스 ID가 이 세션에 반환됐습니다'],
      [/^Token with a zeroed signature accepted \(status (\d+), same response as the valid token\)$/, '서명을 0으로 채운 토큰이 받아들여짐 (상태 $1, 정상 토큰과 같은 응답)'],
      [/^Unsigned token with alg "(.+)" accepted \(status (\d+)\)$/, 'alg가 "$1"인 서명 없는 토큰이 받아들여짐 (상태 $2)'],
      [/^Token re-signed with exp one week in the past was accepted \(status (\d+)\)$/, 'exp를 일주일 전으로 바꿔 다시 서명한 토큰이 받아들여짐 (상태 $1)'],
      [/^(.+) — DNS only$/, function (m) { return each(m[1]) + ' — DNS 조회만 확인됨'; }],
      [/^Server-side request forgery \(out-of-band\)$/, '서버 측 요청 위조 SSRF (외부 콜백)'],
      [/^Operating system command injection \(out-of-band\)$/, '운영체제 명령 인젝션 (외부 콜백)'],
      [/^XML external entity injection \(out-of-band\)$/, 'XML 외부 엔티티 인젝션 XXE (외부 콜백)'],
      [/^JNDI lookup of input \(Log4Shell class\)$/, '입력값의 JNDI 조회 (Log4Shell 유형)'],
      [/^Server contacts a host taken from the (.+) header$/, '서버가 $1 헤더의 호스트에 접속함'],
      [/^(.+) The host name was used in this one request only\.$/, function (m) {
        return ({ 'The server requested a URL supplied in the parameter.': '파라미터로 넘긴 URL을 서버가 요청했습니다.', 'A shell command placed in the parameter was executed: the server looked up the unique host name.': '파라미터에 넣은 셸 명령이 실행되어 서버가 고유 호스트 이름을 조회했습니다.',
          'A logged value triggered a JNDI lookup.': '로그에 남은 값이 JNDI 조회를 일으켰습니다.', 'The XML parser loaded an external entity.': 'XML 파서가 외부 엔티티를 불러왔습니다.', 'The server or a system behind it used the header value as an address.': '서버나 그 뒤의 시스템이 헤더 값을 주소로 사용했습니다.' }[m[1]] || m[1]) + ' 이 호스트 이름은 이 요청에만 사용했습니다.';
      }],
      [/^(\w+) contact from (\S+) with (\S+)\n([\s\S]*)$/, '$2에서 $3(으)로 $1 접속\n$4'],
      [/^Server-side prototype pollution \((.+), inherited property\)$/, '서버 측 프로토타입 오염 ($1, 상속 속성)'],
      [/^Server-side prototype pollution \((.+)\)$/, '서버 측 프로토타입 오염 ($1)'],
      [/^JSON responses switched to (\d+)-space indentation after polluting "json spaces"$/, '"json spaces"를 오염시킨 뒤 JSON 응답이 $1칸 들여쓰기로 바뀜'],
      [/^Merging the request body into an object let (.+?) write to Object\.prototype\.[\s\S]*$/, '요청 본문을 객체에 병합하면서 $1 키로 Object.prototype에 값을 쓸 수 있었습니다. Express는 "json spaces" 설정을 일반 객체에서 읽으므로 오염된 값이 모든 JSON 응답을 바꿨습니다. 서버 측 프로토타입 오염은 권한 상승이나 원격 코드 실행(예: child_process 옵션)으로 이어지는 경우가 많습니다.'],
      [/^A clean follow-up response contains the injected property (.+)$/, '이후 정상 응답에 주입한 속성 $1 포함'],
      [/^A clean follow-up response contains (.+)$/, '이후 정상 응답에 $1 포함'],
      [/^Race condition: a limit was passed (\d+) times$/, '경쟁 상태: 제한을 $1번 통과'],
      [/^(\d+) of (\d+) simultaneous requests succeeded; the same request afterwards is answered with (\d+)$/, '동시 요청 $2개 중 $1개 성공, 이후 같은 요청의 응답은 $3'],
      [/^Appending (.+) to the value produced a database error.*$/, '값 뒤에 $1 문자를 붙이자 정상 응답에는 없던 데이터베이스 오류가 나왔습니다. 값이 SQL 문에 이어 붙여진다는 뜻입니다.'],
      [/^true condition ≈ original \(similarity (.+?)\), false condition differs \(status (\d+), similarity (.+?)\)$/, '참 조건은 원래 응답과 비슷하고(유사도 $1) 거짓 조건은 다름 (상태 $2, 유사도 $3)'],
      [/^Server-side template injection \((.+)\)$/, '서버 측 템플릿 인젝션 ($1)'],
      [/^Server-side template injection$/, '서버 측 템플릿 인젝션'],
      [/^(.+) \((.+) evaluated\)$/, '$1 ($2 계산됨)'],
      [/^The expression (.+) was evaluated by the server: the response contains (\S+)\. Syntax family: (.+?)\.(?: Engine fingerprint: (.+?)\.)? SSTI usually leads to remote code execution\.$/, function (m) { return '서버가 식 ' + m[1] + '을(를) 계산해 응답에 ' + m[2] + '이(가) 나왔습니다. 문법 계열: ' + m[3] + '.' + (m[4] ? ' 식별된 엔진: ' + m[4] + '.' : '') + ' SSTI는 대개 원격 코드 실행으로 이어집니다.'; }],
      [/^SSTI confirmed by SSTImap(.*)$/, 'SSTImap이 확정한 SSTI$1'],
      [/^SSTImap identified a template injection point\.(?: Capabilities:\n([\s\S]*))?$/, function (m) { return 'SSTImap이 템플릿 인젝션 지점을 확인했습니다.' + (m[1] ? ' 가능한 작업:\n' + m[1] : ''); }],
      [/^A (.+) gadget generated by ysoserial was sent in place of the observed serialized object\. (The server raised)?[\s\S]*$/, function (m) { return '관찰된 직렬화 객체 대신 ysoserial로 만든 ' + m[1] + ' 가젯을 보냈습니다. ' + (m[2] ? '처리 중 역직렬화 오류가 나서 공격자가 보낸 객체를 역직렬화하는 것이 확인됐습니다. ' : '응답이 바뀌어 값이 역직렬화되는 것으로 보입니다. ') + 'URLDNS는 조회만 하며, 서버의 클래스패스에 맞는 가젯이면 코드 실행까지 갈 수 있습니다.'; }],
      [/^(\d+) session\(s\) incl\. anonymous$/, '세션 $1개 (비로그인 포함)'],
      [/^Burp Collaborator is not available: (.+)$/, 'Burp Collaborator를 쓸 수 없습니다: $1'],
      [/^(?:([\w /().&-]+): )?The proxy at (\S+) does not identify as Burp Suite\..*$/, '$2의 프록시가 Burp Suite로 확인되지 않습니다. 응답이 멈추거나 모두 실패하면 설정 → Burp 포트 자동 감지를 사용하세요.'],
      [/^(?:\w+: )?Burp proxy (\S+) is not reachable\..*$/, 'Burp 프록시 $1에 연결할 수 없습니다. 설정 → Burp 포트 자동 감지를 사용하거나 프록시 전송을 끄세요.'],
      [/^(.+?): timed out after (\d+) s$/, function (m) { return each(m[1]) + ': ' + m[2] + '초가 지나 중단됨'; }],
      [/^(.+?): exited with code (-?\d+) for (.+) — Python dependencies installed\?$/, function (m) { return each(m[1]) + ': ' + m[3] + '에서 종료 코드 ' + m[2] + '. Python 의존성이 설치되어 있는지 확인하세요.'; }],
      [/^(.+) \((Spring Boot|Jolokia|Git|Config|GraphQL|OpenAPI|Flask \/ Werkzeug|Laravel|ASP\.NET|PHP|Apache httpd|Ruby on Rails|Go|H2|WordPress|Prometheus|macOS)\)$/, function (m) { return each(m[1]) + ' (' + m[2] + ')'; }],
      // projects
      [/^The folder could not be renamed\. Close files of the project that are open in other programs\. \((.+)\)$/, '폴더 이름을 바꾸지 못했습니다. 다른 프로그램에서 연 프로젝트 파일을 닫고 다시 시도하세요. ($1)'],
      [/^Some files of the project could not be deleted: (.+)$/, '프로젝트의 일부 파일을 삭제하지 못했습니다: $1'],
      [/^The folder could not be opened: (.+)$/, '폴더를 열지 못했습니다: $1'],
      [/^(\S+) could not be deleted: (.+)$/, '$1을(를) 삭제하지 못했습니다: $2'],
      [/^Results could not be saved: (\d+) result\(s\) are only in memory$/, '결과를 저장하지 못했습니다. $1개는 메모리에만 있어 종료하면 사라집니다.'],
      [/^Results could not be saved: (.+)$/, '결과를 저장하지 못했습니다: $1'],
      [/^Results are not saved: (.+) cannot be used \((.+)\)$/, '결과가 저장되지 않습니다. $1 폴더를 쓸 수 없습니다 ($2)'],
      // fuzzer
      [/^confirmed:(.+)$/, '확인됨: $1'],
      [/^owner:(.+)$/, '소유 세션: $1'],
      [/^HTTP (\d+) → (\d+)$/, 'HTTP $1 → $2'],
      [/^(\d+) ms \(baseline (\d+) ms\)$/, '$1 ms (원래 $2 ms)'],
      [/^a different object of the same shape was returned \(similarity (.+)\)$/, '구조는 같고 내용이 다른 객체가 반환됨 (유사도 $1)'],
      [/^(\d+) of (\d+) responses look like this$/, '응답 $2개 중 $1개가 이런 형태'],
      [/^true condition matches the original response \((\d+) B\), false condition differs \((\d+), (\d+) B\)$/, '참 조건은 원래 응답과 같고($1 B) 거짓 조건은 다름 ($2, $3 B)'],
      [/^(\d+) request\(s\) got no response\. Last error: (.+)$/, '요청 $1개가 응답을 받지 못했습니다. 마지막 오류: $2'],
      [/^All (\d+) responses returned (\d+)\. If the original request works in Burp, check that the proxy port \((.+?)\).*$/, '응답 $1개가 모두 $2입니다. 원래 요청이 Burp에서 정상이라면 프록시 포트($3)가 Burp 리스너와 같은지(설정 → 자동 감지), 대상에 연결되는지 확인하세요.'],
      [/^ffuf run '(.+)' exited with code (-?\d+)(.*)$/, "ffuf 실행 '$1'의 종료 코드 $2$3"],
      [/^ffuf exited with code (-?\d+)(.*)$/, 'ffuf 종료 코드 $1$2'],
      [/^No responses — (.+)$/, '응답 없음 — $1'],
      [/^Job would send (\d+) requests \(limit (\d+)\); reduce payloads or points(.*)$/, '요청 $1개를 보내게 됩니다(한도 $2개). 페이로드나 지점을 줄이세요$3'],
      [/^Brute force would generate (\d+) payloads \(max (\d+)\); reduce length or charset$/, '페이로드 $1개가 만들어집니다(최대 $2개). 길이나 문자 집합을 줄이세요'],
      [/^More than (\d+) payloads$/, '페이로드가 $1개를 넘습니다']
    ]
  };
})();

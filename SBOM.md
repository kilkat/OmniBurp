# SBOM — OmniBurp 1.0.0

## jar에 포함되는 구성 요소

| 구성 요소 | 버전 | 라이선스 | 비고 |
|---|---|---|---|
| com.fasterxml.jackson.core:jackson-databind (+ core, annotations) | 2.18.2 | Apache-2.0 | `com.omniburp.shaded.jackson`으로 재배치 |
| com.fasterxml.jackson.dataformat:jackson-dataformat-yaml | 2.18.2 | Apache-2.0 | 재배치 |
| org.yaml:snakeyaml (Jackson YAML 의존성) | 2.3 | Apache-2.0 | `com.omniburp.shaded.snakeyaml`로 재배치 |
| Bootstrap (CSS + bundle JS, Popper 포함) | 5.3.3 | MIT | `web/vendor/`, 라이선스 `web/vendor/licenses/` |
| Chart.js | 4.4.4 | MIT | `web/vendor/chart.umd.min.js` |
| Cytoscape.js | 3.30.2 | MIT | `web/vendor/cytoscape.min.js` |
| JWT 약한 시크릿 사전 | — | 자체 작성 | `wordlists/jwt-secrets.txt` (흔한 기본값·예제 시크릿 목록) |

## 컴파일 전용 (배포 jar에 미포함)

| 구성 요소 | 버전 | 라이선스 | 비고 |
|---|---|---|---|
| net.portswigger.burp.extensions:montoya-api | 2025.5 | Burp Suite 이용 약관 | Burp 런타임이 제공 |

## 테스트 전용

| 구성 요소 | 버전 | 라이선스 |
|---|---|---|
| org.junit.jupiter:junit-jupiter | 5.11.4 | EPL-2.0 |
| com.h2database:h2 | 2.3.232 | MPL-2.0 / EPL-1.0 | 취약 랩의 SQL DB (테스트 클래스패스 전용) |
| Jinja2 (Python, 취약 랩 실행 시) | 사용자 환경 | BSD-3-Clause | 설치되어 있을 때만 사용 |

## 외부 실행 도구 (번들하지 않음, 별도 프로세스로 실행)

| 도구 | 확인 버전 | 라이선스 | 비고 |
|---|---|---|---|
| ffuf | 2.3.0 | MIT | 사용자 환경에 설치 |
| CodeQL CLI | 최신 릴리스 | GitHub CodeQL Terms and Conditions | 사용자 환경에 설치 |
| Semgrep | 최신 릴리스 | LGPL-2.1 (규칙: Semgrep Rules License) | 사용자 환경에 설치 |
| nuclei | 3.11.1 | MIT | 사용자 환경에 설치, 템플릿은 별도(MIT) |
| SSTImap | 1.x (git HEAD) | GPL-3.0 | 소스를 포함하거나 링크하지 않고 외부 프로세스로만 호출, 의존성은 도구 전용 venv |
| sqlmap | 1.x (git HEAD) | GPL-2.0 | 외부 프로세스로만 호출 |
| Claude Code (`claude`) | 2.1.355 | Anthropic 약관 | 선택 사항. AI 오케스트레이터가 외부 프로세스로 실행, 번들하지 않음 |
| Codex CLI (`codex`) | 0.167.0-alpha.3.2 | Apache-2.0 | 선택 사항. AI 오케스트레이터가 외부 프로세스로 실행, 번들하지 않음 |
| ysoserial | 릴리스 최신 | MIT | 릴리스 jar를 다운로드해 외부 프로세스로만 호출, 번들하지 않음 |

## 빌드 도구

| 구성 요소 | 버전 | 라이선스 |
|---|---|---|
| Gradle (wrapper) | 9.8.1 | Apache-2.0 |
| com.gradleup.shadow | 9.6.1 | Apache-2.0 |

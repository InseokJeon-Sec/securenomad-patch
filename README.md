# Patch First

실제 악용 여부와 악용 가능성을 기준으로 먼저 조치할 취약점을 추려 보여 주는 사이트.
주소는 `https://patch.securenomad.kr`이며 [SecureNomad 위키](https://wiki.securenomad.kr)와 별도로 운영한다.

## 구조

| 위치 | 내용 |
|---|---|
| `collector/collect.py` | 수집, 우선순위 산정, JSON 생성 (Python 표준 라이브러리만 사용) |
| `collector/cwe_ko.json` | CWE 번호와 한글 유형 이름 |
| `collector/translate.py` | CVE 설명 한글 번역 (Claude API). `ko_seed.json`은 기본 번역 |
| `content/` | 수동으로 쓰는 요약 리포트(`reports/`)와 관련 지식(`terms.json`) |
| `collector/content.py` | 리포트 검사와 내보내기. 잘못된 내용이 있으면 배포를 멈춘다 |
| `src/` | 화면 (React, Vite) |
| `.github/workflows/deploy.yml` | 2시간마다 자동 수집·배포 (매 홀수 시 17분 KST, 07:17 실행 때만 `status` 브랜치에 기록). GitHub 예약은 몇 시간씩 늦을 수 있다 |

수집 결과(`public/data/`)와 직전 데이터(`.cache/`)는 저장소에 올리지 않는다. 매번 GitHub Actions에서 만들어 배포한다.

## 처음 공개하는 순서

1. GitHub Desktop: **File > Add local repository**에서 이 폴더를 고르고, 안내가 나오면 **create a repository**를 누른다. 이름은 `securenomad-patch`.
2. **Publish repository**를 누른다. **Keep this code private**는 해제한다(무료 계정의 Pages는 공개 저장소에서만 동작한다).
3. GitHub 저장소 **Settings > Pages > Source**를 **GitHub Actions**로 바꾼다.
4. **Actions > Collect and deploy > Run workflow**를 누른다. 2번 직후의 첫 자동 실행은 3번 설정 전이라 실패할 수 있다.
5. `https://inseokjeon-sec.github.io/securenomad-patch/`에서 화면을 확인한다.
6. DNS 관리 화면에서 CNAME 레코드를 추가한다: 이름 `patch`, 값 `inseokjeon-sec.github.io`.
7. **Settings > Pages > Custom domain**에 `patch.securenomad.kr`을 넣는다. 확인이 끝나면 **Enforce HTTPS**를 켠다.

Actions로 배포하는 저장소는 `CNAME` 파일이 필요 없다. 주소는 7번 설정으로 정해진다.

## 운영

- **수집 실패:** 소스 하나가 실패하면 직전 데이터로 배포하고 화면의 "수집 상태"에 표시한다. KEV나 CVE 목록을 받지 못했고 직전 데이터도 없으면 배포를 멈추고 기존 화면을 유지한다.
- **확인일:** 즉시·우선 등급에 처음 오른 날(한국 시간)을 `.cache/seen.json`에 기록하고 사이트의 `data/seen.json`에도 올린다. 대시보드의 오늘·이번 주·이번 달 목록이 이 값을 쓴다.
- **예약 실행이 꺼졌을 때:** Actions 탭에서 **Enable workflow**를 누른다. 이를 막기 위해 하루 한 번 `status` 브랜치에 수집 기록을 남긴다. `status` 브랜치는 병합하지 않는다.
- **NVD API 키(선택):** 저장소 **Settings > Secrets and variables > Actions**에 `NVD_API_KEY`로 등록하면 수집이 빨라진다. 코드나 파일에는 적지 않는다.

- **한글 번역:** 같은 화면에 `ANTHROPIC_API_KEY`를 등록하면 수집할 때마다 새 설명을 번역한다. 같은 글은 다시 번역하지 않는다. 변수(Variables)에 `TRANSLATE_ALL`을 `1`로 넣으면 최근 90일 CVE 전체로 넓어진다.

## 로컬에서 보기

```powershell
npm install
py collector/collect.py   # Python 3, Git 필요. 약 700MB를 내려받는다
npm run dev
```

## 지키는 규칙

- 공개 PoC는 있는지만 표시하고 코드와 링크를 싣지 않는다. `safe_refs()`가 걸러 내며 테스트로 확인한다.
- 우선순위 규칙을 바꾸면 `priority()`, 테스트, 화면의 "산정 기준"(`src/Criteria.jsx`)을 함께 고친다.

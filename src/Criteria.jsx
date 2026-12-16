import {useData} from './lib.js';
import {Ext, Pri} from './parts.jsx';
import {Sources} from './Dashboard.jsx';

const RULES = [
  [1, ['CISA KEV에 등재됨', 'CISA SSVC 판단이 "악용 중"'], '노출 자산을 바로 확인하고 패치 또는 차단'],
  [2, ['EPSS 50% 이상', '공개 PoC가 있고, 공격 자동화가 가능하며, 시스템 전체에 영향', '공개 PoC가 있고 CVSS 9.0 이상'], '정기 패치를 기다리지 않고 앞당겨 처리'],
  [3, ['CVSS 7.0 이상', 'EPSS 10% 이상', '공개 PoC 있음'], '정기 패치 주기에 포함'],
  [4, ['위 조건에 모두 해당하지 않음'], '변화가 있는지 관찰'],
  [0, ['CVSS와 SSVC 평가가 모두 없고 위 조건에도 해당하지 않음'], '벤더 권고를 직접 확인'],
];
const USE = [
  ['CISA KEV', '실제 악용이 확인된 취약점, 조치 기한, 랜섬웨어 사용 여부, 침해 흔적 조사 대상 여부', 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'],
  ['CVE Program', 'CVE 원문, 영향 제품과 버전, 발급 기관의 CVSS', 'https://www.cve.org/'],
  ['CISA Vulnrichment', '악용 상태, 자동화 가능성, 기술적 영향(SSVC)', 'https://github.com/cisagov/vulnrichment'],
  ['FIRST EPSS', '30일 안에 악용될 확률 추정치', 'https://www.first.org/epss/'],
  ['NVD', 'NVD가 매긴 CVSS와 분석 상태', 'https://nvd.nist.gov/'],
  ['SecureNomad News', '주간 보안 브리핑에서 다룬 CVE', 'https://wiki.securenomad.kr/news'],
];

export default function Criteria() {
  const {data: d} = useData('dash.json');
  return (
    <div className="prose">
      <section className="lead"><h1>산정 기준</h1>
        <p>CVSS는 취약점이 얼마나 위험한지를, KEV와 EPSS는 실제로 공격에 쓰이는지를 알려 줍니다. Patch First는 악용 여부를 먼저 보고, 심각도를 그다음에 봅니다.</p></section>
      <section><h2>우선순위 규칙</h2>
        <p>위에서부터 차례로 확인해 처음 맞는 등급을 매깁니다. 한 등급의 조건은 하나만 맞아도 됩니다.</p>
        <div className="scroll"><table className="plain rules"><thead><tr><th scope="col">등급</th><th scope="col">조건</th><th scope="col">권장 대응</th></tr></thead>
          <tbody>{RULES.map(([p, c, a]) => <tr key={p}><th scope="row"><Pri p={p} /></th><td><ul>{c.map((x) => <li key={x}>{x}</li>)}</ul></td><td>{a}</td></tr>)}</tbody></table></div>
        <p>대표 CVSS는 발급 기관(CNA), NVD, CISA 순으로 고르고, 같은 출처에 여러 버전이 있으면 v3.1, v3.0, v4.0 순으로 씁니다. 상세 화면에서는 모든 점수를 출처와 함께 보여드립니다.</p></section>
      <section><h2>새로 확인된 취약점</h2>
        <p>즉시 또는 우선 등급에 오른 날을 한국 시간으로 셉니다. KEV는 미국 낮에 올라와 한국에서는 다음 날 새벽에 확인되므로 등재일 다음 날로 셉니다. 공개된 지 오래된 CVE도 새로 악용이 확인되면 그날 목록에 나옵니다.</p>
        <p>등급 변화는 2026년 12월 16일부터 기록합니다. 그 전에 우선 등급이던 항목은 공개일을 확인일로 씁니다.</p></section>
      <section><h2>한계</h2>
        <ul>
          <li>기준값은 SecureNomad가 정한 것이며 공인된 척도가 아닙니다.</li>
          <li>자산의 인터넷 노출, 업무 중요도, 보완 통제는 반영하지 않습니다. 실제 순서는 조직 환경에 맞춰 조정해 주세요.</li>
          <li>KEV 기한은 미국 연방기관에 적용되는 날짜입니다.</li>
          <li>KEV에 없다는 것이 악용되지 않는다는 뜻은 아닙니다.</li>
          <li>제품명과 유형은 자동으로 정리하므로 원문과 표현이 다를 수 있습니다.</li>
        </ul></section>
      <section><h2>담는 범위</h2>
        <p>KEV 전체, 최근 90일 동안 공개된 CVE, News에서 다룬 CVE를 담고 있습니다. 공개 PoC는 있는지만 표시하고, 코드와 링크는 싣지 않습니다.</p></section>
      <section><h2>소스</h2>
        <div className="scroll"><table className="plain"><thead><tr><th scope="col">소스</th><th scope="col">쓰는 항목</th></tr></thead>
          <tbody>{USE.map(([n, u, l]) => <tr key={n}><th scope="row"><Ext href={l}>{n}</Ext></th><td>{u}</td></tr>)}</tbody></table></div>
        {d ? <><h3>수집 상태</h3><Sources sources={d.sources} /></> : null}</section>
    </div>
  );
}

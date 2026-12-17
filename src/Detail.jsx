import {useEffect} from 'react';
import {SEV, detailPath, dueState, dueText, pct, target, useData} from './lib.js';
import {Ext, Pri, Score, Wait} from './parts.jsx';
import {InReports} from './Reports.jsx';

const EXP = {active: '악용 중', poc: '공개 PoC 있음', none: '확인된 악용 없음'};
const AUTO = {yes: '가능', no: '어려움'};
const IMPACT = {total: '시스템 전체', partial: '일부'};
const SRC = {CNA: '발급 기관(CNA)', NVD: 'NVD', CISA: 'CISA'};
const NVD = {Analyzed: '분석 완료', Modified: '분석 후 변경', 'Awaiting Analysis': '분석 대기', 'Undergoing Analysis': '분석 중', Received: '접수', Deferred: '분석 보류', 'Not Scheduled': '분석 예정 없음', Rejected: '철회'};
const sevOf = (s) => (s >= 9 ? 'C' : s >= 7 ? 'H' : s >= 4 ? 'M' : s > 0 ? 'L' : 'N');

const Out = ({id}) => (
  <p className="out"><Ext href={`https://www.cve.org/CVERecord?id=${id}`}>CVE.org 기록</Ext><Ext href={`https://nvd.nist.gov/vuln/detail/${id}`}>NVD 기록</Ext></p>
);

// 한글 번역을 먼저, 원문을 바로 아래에 보여 준다
function Desc({d}) {
  const kev = d.k && d.k.desc !== d.ds ? d.k : null;
  const any = d.tk || d.dk || kev?.ko;
  return (
    <section className="desc"><h2>설명</h2>
      {any ? <div className="ko">
        {d.tk ? <h3>{d.tk}</h3> : null}
        {kev?.ko ? <p>{kev.ko}</p> : null}
        {d.dk ? <p>{d.dk}</p> : null}
        <p className="dim">AI 번역입니다. 버전과 조건은 아래 원문으로 확인해 주세요.</p>
      </div> : <p className="dim">아직 한글 번역이 없어 원문만 보여드립니다.</p>}
      <div className="en" lang="en">
        <h4 lang="ko">원문</h4>
        <h3>{d.t}</h3>
        {kev ? <p>{kev.desc}</p> : null}
        <p>{d.ds}</p>
      </div>
    </section>
  );
}

export default function Detail({id}) {
  const {data, error} = useData(detailPath(id));
  const d = data?.[id];
  const name = d ? target(d.v, d.pr) : '';
  useEffect(() => {
    document.title = `${id}${name ? ` ${name}` : ''} | Patch First`;
    return () => { document.title = 'Patch First | 지금 조치할 취약점'; };
  }, [id, name]);

  if (!data && error?.status !== 404) return <Wait error={error} />;
  if (!d) return (
    <div className="empty"><h1>{id}</h1>
      <p>이 사이트에 없는 CVE입니다. KEV 전체, 최근 90일 공개분, News에서 다룬 CVE만 담고 있습니다.</p><Out id={id} /></div>
  );
  const main = d.m && d.cv.find((c) => c.src === d.m[0] && c.ver === d.m[1]);
  return (
    <article className="detail">
      <header>
        <p className="crumb"><a href="#/list">취약점</a></p>
        <h1>{name || id}{d.ty ? <span>{d.ty}</span> : null}</h1>
        <p className="idline"><code>{id}</code>{d.sn ? <span>{d.sn} 확인</span> : null}{d.p ? <span>{d.p} 공개</span> : null}{d.u ? <span>{d.u} 변경</span> : null}{d.by ? <span>발급 {d.by}</span> : null}</p>
      </header>

      <section className={`verdict v${d.pi}`}>
        <div><h2>우선순위</h2><Pri p={d.pi} /></div>
        <div><h2>이렇게 판단한 근거</h2><ul>{d.wy.map((w) => <li key={w}>{w}</li>)}</ul></div>
        {d.k ? <div><h2>KEV 조치 기한</h2><p className={`due-left ${dueState(d.k.due)}`}><b>{dueText(d.k.due)}</b></p><p className="dim n">{d.k.added} 등재, {d.k.due} 기한</p></div> : null}
      </section>
      {d.k && (d.k.triage || d.k.ransom) ? (
        <ul className="alerts">
          {d.k.triage ? <li>CISA가 침해 흔적 조사를 함께 요구한 항목입니다. 패치만으로 끝내지 말고 이미 침해됐는지도 확인해 주세요.</li> : null}
          {d.k.ransom ? <li>랜섬웨어 공격에 쓰인 것으로 확인됐습니다.</li> : null}
        </ul>
      ) : null}

      <div className="cols2">
        <div>
          <Desc d={d} />

          <section><h2>영향받는 제품과 버전</h2>
            {d.af.length ? <div className="scroll"><table className="plain"><thead><tr><th scope="col">제품</th><th scope="col">영향 버전</th></tr></thead>
              <tbody>{d.af.map((a, i) => <tr key={i}><th scope="row">{target(a[0], a[1])}</th><td>{a[2].length ? a[2].map((x) => <div key={x} className="n">{x}</div>) : <span className="dim">원문에 명시 없음</span>}{a[3] ? <div className="dim">외 {a[3]}개 범위</div> : null}</td></tr>)}</tbody></table></div>
              : <p className="dim">원문에 제품 정보가 없습니다. 권고 문서를 확인해 주세요.</p>}
            {d.am ? <p className="dim">외 제품 {d.am}개는 CVE.org 기록에서 확인할 수 있습니다.</p> : null}</section>

          <InReports id={id} />
          {d.nw ? <section><h2>이 취약점을 다룬 글</h2><ul className="news">{d.nw.map((n) => <li key={n.url}><Ext href={n.url}><span>{n.title}</span></Ext></li>)}</ul></section> : null}

          <section><h2>권고와 패치</h2>
            {d.rf.length ? <ul className="refs">{d.rf.map(([k, u]) => <li key={u}><span>{k}</span><Ext href={u} rel="noopener noreferrer nofollow">{u.replace(/^https?:\/\//, '')}</Ext></li>)}</ul>
              : <p className="dim">벤더 권고나 패치로 표시된 링크가 없습니다. 아래 원본 기록을 확인해 주세요.</p>}
            <Out id={id} /></section>
        </div>

        <aside>
          <section><h2>CVSS</h2>
            {d.cv.length ? <table className="plain"><tbody>{d.cv.map((c, i) => <tr key={i}><th scope="row">{SRC[c.src]}<small>v{c.ver}{c === main ? ', 대표 점수' : ''}</small></th><td className="r"><span className="sevn">{SEV[sevOf(c.score)]}</span><Score s={c.score} sev={sevOf(c.score)} /></td></tr>)}</tbody></table>
              : <p className="dim">공개된 점수가 없습니다.</p>}
            {main?.vector ? <p className="vec"><code>{main.vector}</code></p> : null}
            {d.ns ? <p className="dim">NVD 상태: {NVD[d.ns] || d.ns}</p> : null}</section>
          <section><h2>EPSS</h2>
            {d.ep ? <><p className="big n">{pct(d.ep[0])}</p><p className="dim">30일 안에 악용될 확률의 추정치입니다. 전체 CVE 가운데 {(d.ep[1] * 100).toFixed(1)} 백분위에 해당합니다.</p></> : <p className="dim">아직 점수가 없습니다.</p>}</section>
          <section><h2>CISA 판단(SSVC)</h2>
            {d.sv ? <dl className="kv"><div><dt>악용</dt><dd>{EXP[d.sv[0]] || '미정'}</dd></div><div><dt>공격 자동화</dt><dd>{AUTO[d.sv[1]] || '미정'}</dd></div><div><dt>기술적 영향</dt><dd>{IMPACT[d.sv[2]] || '미정'}</dd></div></dl>
              : <p className="dim">아직 판단이 없습니다.</p>}</section>
          {d.cw.length ? <section><h2>약점 유형</h2><p>{d.cw.map((c) => <Ext key={c} className="cwe" href={`https://cwe.mitre.org/data/definitions/${c.slice(4)}.html`}>{c}</Ext>)}</p></section> : null}
        </aside>
      </div>
    </article>
  );
}

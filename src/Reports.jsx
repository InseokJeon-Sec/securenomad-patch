import {Fragment, useEffect} from 'react';
import {dueState, dueText, kday, load, md, today, useData} from './lib.js';
import {Ext, Wait} from './parts.jsx';

// 대시보드 위쪽에 쓰이므로 미리 받아 화면이 밀리지 않게 한다
load('reports/index.json').catch(() => {});

// 글 안의 `코드`와 **강조**만 지원한다
export const Txt = ({children}) => children.split(/(`[^`]+`|\*\*[^*]+\*\*)/).map((s, i) =>
  s[0] === '`' ? <code key={i}>{s.slice(1, -1)}</code> : s.startsWith('**') ? <strong key={i}>{s.slice(2, -2)}</strong> : <Fragment key={i}>{s}</Fragment>);

// KEV가 아닌 항목은 조치 기한이 없다
const Due = ({d}) => (d ? <span className={`due-left ${dueState(d)}`}><b>{md(d)} {dueText(d)}</b></span> : <span className="dim">KEV 아님</span>);
const period = (r) => (r.from === r.to ? kday(r.from) : `${kday(r.from)} ~ ${kday(r.to)}`);

const Term = ({t, open}) => (
  <details className="term" open={open}><summary>{t.name}</summary>
    <p><Txt>{t.what}</Txt></p><p className="why"><b>보안에서 중요한 이유</b> <Txt>{t.why}</Txt></p></details>
);

const Block = ({title, list, ordered, className}) => {
  if (!list?.length) return null;
  const L = ordered ? 'ol' : 'ul';
  return <div className={className}><h3>{title}</h3><L>{list.map((x) => <li key={x}><Txt>{x}</Txt></li>)}</L></div>;
};

export function Report({id}) {
  const {data: r, error} = useData(`reports/${id}.json`);
  useEffect(() => {
    if (r) document.title = `${r.title} | Patch First`;
    return () => { document.title = 'Patch First | 지금 조치할 취약점'; };
  }, [r]);
  if (error?.status === 404) return <div className="empty"><h1>없는 리포트</h1><p><a href="#/reports">리포트 목록으로 이동</a></p></div>;
  if (!r) return <Wait error={error} />;
  const go = (i) => { const e = document.getElementById(`it-${i}`); e.scrollIntoView(); e.focus({preventScroll: true}); };
  const shown = new Set();   // 처음 나오는 관련 지식만 펼쳐 둔다
  const first = (k) => !shown.has(k) && !!shown.add(k);
  const restTerms = [...new Set(r.rest.map((x) => x[5]).filter(Boolean))];
  return (
    <article className="report">
      <header className="rp-head">
        <p className="crumb"><a href="#/reports">리포트</a></p>
        <h1>{r.title}</h1>
        <p className="idline"><span>{period(r)}</span><span>{r.asOf} 기준으로 작성</span>
          <button type="button" className="print" onClick={() => window.print()}>인쇄, PDF로 저장</button></p>
        <ol className="rp-sum">{r.summary.map((s) => <li key={s}><Txt>{s}</Txt></li>)}</ol>
        <p className="dim">{r.scope}</p>
      </header>

      <section><h2>먼저 조치할 순서</h2>
        <div className="scroll"><table className="plain rp-t">
          <thead><tr><th scope="col">제품</th><th scope="col">무엇이 문제인가</th><th scope="col">수정 버전</th><th scope="col">CVSS</th><th scope="col">KEV 조치 기한</th></tr></thead>
          <tbody>{r.items.map((i, n) => (
            <tr key={i.name}><th scope="row"><button type="button" onClick={() => go(n)}><i>{n + 1}</i>{i.name}</button></th>
              <td>{i.line}</td><td className="n" data-l="수정 버전">{i.fix}</td><td data-l="CVSS"><b className="n">{i.score?.toFixed(1) ?? '없음'}</b></td><td><Due d={i.due} /></td></tr>))}</tbody></table></div></section>

      {r.items.map((i, n) => (
        <section className="rp-item" key={i.name} id={`it-${n}`} tabIndex={-1}>
          <header><h2><i>{n + 1}</i>{i.name}</h2><p>{i.line}</p>
            <p className="rp-meta">{i.cves.map((c) => <a key={c} className="id" href={`#/${c}`}>{c}</a>)}<Due d={i.due} /></p></header>
          <div className="rp-cols">
            <div className="rp-main">
              <div><h3>어떤 취약점인가요</h3>{i.what.map((x) => <p key={x}><Txt>{x}</Txt></p>)}</div>
              <Block title="우리도 해당되나요" list={i.who} />
              <Block title="조치 방법" list={i.do} ordered className="rp-do" />
              <Block title="바로 조치하기 어렵다면" list={i.hold} />
              <Block title="이미 침해됐는지 확인" list={i.check} />
              <p className="rp-src"><b>출처</b>{i.src.map(([a, u]) => <Ext key={u} href={u}>{a}</Ext>)}</p>
            </div>
            <aside aria-label={`${i.name} 관련 지식`}><h3>관련 지식</h3>{i.terms.map((k) => <Term key={k} t={r.termsMap[k]} open={first(k)} />)}</aside>
          </div>
        </section>
      ))}

      {r.rest?.length ? <section><h2>함께 확인할 취약점 {r.rest.length}건</h2>
        <div className="scroll"><table className="plain rp-t rp-rest">
          <thead><tr><th scope="col">제품</th><th scope="col">무엇이 문제인가</th><th scope="col">조치</th><th scope="col">KEV 조치 기한</th></tr></thead>
          <tbody>{r.rest.map(([c, name, what, act, due]) => (
            <tr key={c}><th scope="row">{name}<a className="id" href={`#/${c}`}>{c}</a></th><td><Txt>{what}</Txt></td><td><Txt>{act}</Txt></td><td><Due d={due} /></td></tr>))}</tbody></table></div>
        {restTerms.some((k) => !shown.has(k)) ? <div className="rp-terms"><h3>관련 지식</h3><div>{restTerms.filter((k) => !shown.has(k)).map((k) => <Term key={k} t={r.termsMap[k]} open />)}</div></div> : null}
      </section> : null}

      {r.carry?.length ? <section><h2>이어서 볼 조치 기한</h2>
        <p className="dim">지난 리포트와 그 전에 나온 항목 중 아직 기한이 남았거나 막 지난 것입니다. 기한이 가까운 순서입니다.</p>
        <div className="scroll"><table className="plain rp-t rp-carry">
          <thead><tr><th scope="col">제품</th><th scope="col">할 일</th><th scope="col">KEV 조치 기한</th></tr></thead>
          <tbody>{[...r.carry].sort((a, b) => a.due.localeCompare(b.due)).map((c) => (
            <tr key={c.name}><th scope="row">{c.name}<span className="ids">{c.cves.map((x) => <a key={x} className="id" href={`#/${x}`}>{x}</a>)}</span></th>
              <td><Txt>{c.note}</Txt>{c.report ? <a className="rp-from" href={`#/reports/${c.report}`}>{md(c.report)} 리포트</a> : null}</td><td><Due d={c.due} /></td></tr>))}</tbody></table></div>
      </section> : null}

      <section className="rp-note"><h2>참고</h2><ul>{r.note.map((x) => <li key={x}><Txt>{x}</Txt></li>)}<li>이 리포트는 AI가 공개 자료를 모아 쓴 초안을 바탕으로 합니다. 업데이트 전에 벤더 권고 원문으로 버전을 확인해 주세요.</li></ul>
        <p className="rp-src"><b>출처</b>{r.src.map(([a, u]) => <Ext key={u} href={u}>{a}</Ext>)}</p></section>
    </article>
  );
}

const Row = ({r}) => (
  <li><a href={`#/reports/${r.id}`}><time dateTime={r.date}>{kday(r.date, {weekday: 'short'})}</time>
    <span><b>{r.title}</b><small>{r.names.slice(0, 5).join(', ')}{r.names.length > 5 ? ` 외 ${r.names.length - 5}개 제품` : ''}</small></span>
    <em className="n">{r.cves.length}건</em></a></li>
);

export function Reports() {
  const {data, error} = useData('reports/index.json');
  if (!data) return <Wait error={error} />;
  return (
    <div className="reports">
      <section className="lead"><h1>리포트</h1>
        <p>새로 악용이 확인된 취약점을 골라 무엇이 문제인지, 어떻게 조치하는지, 알아 두면 좋은 배경지식은 무엇인지 정리합니다.</p></section>
      {data.reports.length ? <ul className="rp-list">{data.reports.map((r) => <Row key={r.id} r={r} />)}</ul> : <p className="dim">아직 리포트가 없습니다.</p>}
      <section className="rp-terms"><h2>관련 지식 모아 보기</h2><p className="dim">리포트에서 다룬 용어입니다. 리포트가 늘어나면 함께 쌓입니다.</p>
        <div>{Object.entries(data.terms).sort((a, b) => a[1].name.localeCompare(b[1].name, 'ko')).map(([k, t]) => <Term key={k} t={t} />)}</div></section>
    </div>
  );
}

// 대시보드 현황 바로 아래: 최근 리포트의 결론과 대상 제품. 자세히 볼지 여기서 판단한다
export function Latest() {
  const {data} = useData('reports/index.json');
  const r = data?.reports[0];
  if (!r) return null;
  const to = `#/reports/${r.id}`, more = r.cves.length;
  return (
    <section className="latest" aria-labelledby="h-rp">
      <header><p><b>{r.date === today() ? '오늘의 리포트' : `${kday(r.date)} 리포트`}</b><span>{period(r)} 확인분, {more}건</span></p>
        <h2 id="h-rp"><a href={to}>{r.title}</a></h2></header>
      <ul>{r.summary.map((s) => <li key={s}><Txt>{s}</Txt></li>)}</ul>
      <footer><p><b>자세히 다룬 제품</b> {r.names.join(' / ')}</p><a className="btn" href={to}>리포트 자세히 보기</a></footer>
    </section>
  );
}

// 상세: 이 CVE를 다룬 리포트
export function InReports({id}) {
  const {data} = useData('reports/index.json');
  const rs = data?.reports.filter((r) => r.cves.includes(id)) ?? [];
  return rs.length ? <section><h2>설명과 조치를 정리한 리포트</h2><ul className="in-rp">{rs.map((r) => <li key={r.id}><a href={`#/reports/${r.id}`}>{md(r.date)} {r.title}</a></li>)}</ul></section> : null;
}

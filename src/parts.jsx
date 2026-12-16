import {useState} from 'react';
import {PRI, SEV, FLAG, addDays, days, dueState, dueText, md, num, pct, target, today} from './lib.js';

export const Pri = ({p}) => <span className={`pri p${p}`}>{PRI[p].name}</span>;

export const Wait = ({error, what = '데이터'}) => error
  ? <div className="empty" role="alert"><p>{what}를 불러오지 못했다. 네트워크 연결을 확인하고 새로고침한다.</p>
      <button type="button" onClick={() => window.location.reload()}>새로고침</button></div>
  : <div className="empty" aria-live="polite"><p>불러오는 중</p></div>;

export function Marks({flags}) {
  return (
    <span className="marks">
      {flags & FLAG.ransom ? <span className="mk hot">랜섬웨어</span> : null}
      {flags & FLAG.kev ? <span className="mk">KEV</span> : null}
      {flags & FLAG.poc ? <span className="mk">공개 PoC</span> : null}
      {flags & FLAG.news ? <span className="mk">News</span> : null}
    </span>
  );
}

export function Table({rows, showDate = 'pub'}) {
  return (
    <div className="scroll">
      <table className="list">
        <thead><tr>
          <th scope="col">우선순위</th><th scope="col">취약점</th>
          <th scope="col" className="r">CVSS</th><th scope="col" className="r">EPSS</th>
          <th scope="col" className="r">{showDate === 'added' ? 'KEV 등재' : '공개'}</th>
        </tr></thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.id}>
              <td><Pri p={r.pri} /></td>
              <td className="what">
                <a href={`#/${r.id}`}><b>{target(r.vendor, r.product) || r.id}</b>{r.type ? <span>{r.type}</span> : null}</a>
                <div className="sub"><code>{r.id}</code><Marks flags={r.flags} /></div>
                <p lang="en">{r.title}</p>
              </td>
              <td className="r" data-l="CVSS">{r.score == null ? <span className="dim">없음</span> : <><b className="n">{r.score.toFixed(1)}</b> <span className={`sev s${r.sev}`}>{SEV[r.sev]}</span></>}</td>
              <td className="r n" data-l="EPSS">{r.epss == null ? <span className="dim">없음</span> : pct(r.epss)}</td>
              <td className="r n" data-l={showDate === 'added' ? '등재' : '공개'}>{(showDate === 'added' ? r.added : r.pub).slice(2).replaceAll('-', '.')}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// 조치 기한표: KEV 등재일부터 기한까지를 막대로, 오늘을 세로선으로 그린다
export function DueChart({rows}) {
  const [all, setAll] = useState(false);
  const t = today();
  const sorted = [...rows].sort((a, b) => {
    const x = days(t, a.due), y = days(t, b.due);
    if ((x < 0) !== (y < 0)) return x < 0 ? 1 : -1;
    return x < 0 ? y - x : x - y;
  });
  const shown = all ? sorted : sorted.slice(0, 12);
  const min = shown.reduce((m, r) => (r.added < m ? r.added : m), addDays(t, -7));
  const max = shown.reduce((m, r) => (r.due > m ? r.due : m), addDays(t, 7));
  const span = days(min, max) + 1;
  const x = (d, end) => `${((days(min, d) + (end ? 1 : 0)) / span) * 100}%`;
  const step = span > 45 ? 14 : span > 24 ? 7 : 3;
  const ticks = [];
  for (let i = days(min, t) % step; i < span; i += step) ticks.push(addDays(min, i));
  return (
    <div className="due">
      <div className="due-axis" aria-hidden="true"><span /><div>
        {ticks.map((d) => <i key={d} className={d === t ? 'now' : ''} style={{left: `${((days(min, d) + 0.5) / span) * 100}%`}}>{d === t ? `오늘 ${md(d)}` : md(d)}</i>)}
      </div><span /></div>
      <ol>
        {shown.map((r) => {
          const s = dueState(r.due);
          return (
            <li key={r.id}>
              <a href={`#/${r.id}`}>
                <span className="due-what"><b>{target(r.vendor, r.product)}</b><small>{r.type || r.id}</small></span>
                <span className="due-track" aria-hidden="true">
                  <i className="due-now" style={{left: x(t), width: `${100 / span}%`}} />
                  <i className={`due-bar ${s}`} style={{left: x(r.added), width: `${((days(r.added, r.due) + 1) / span) * 100}%`}} />
                </span>
                <span className={`due-left ${s}`}><b>{dueText(r.due)}</b><small>{md(r.due)}까지</small></span>
              </a>
            </li>
          );
        })}
      </ol>
      {sorted.length > 12 ? <button type="button" className="more" onClick={() => setAll(!all)}>{all ? '접기' : `${sorted.length - 12}건 더 보기`}</button> : null}
    </div>
  );
}

export function PriorityBar({counts, total}) {
  const order = [1, 2, 3, 4, 0];
  return (
    <div className="pbar">
      <div className="pbar-track" aria-hidden="true">
        {order.map((p, i) => <i key={p} className={`b${p}`} style={{flexGrow: counts[i], minWidth: counts[i] ? 5 : 0}} />)}
      </div>
      <dl>
        {order.map((p, i) => (
          <div key={p}><dt><i className={`dot b${p}`} /><a href={`#/list?pri=${p}&days=90`}>{PRI[p].name}</a></dt>
            <dd><b className="n">{num(counts[i])}</b><small>{PRI[p].desc}</small></dd></div>
        ))}
      </dl>
      <p className="sr">전체 {num(total)}건</p>
    </div>
  );
}

const nice = (v) => {
  const p = 10 ** Math.floor(Math.log10(v || 1));
  return [1, 1.5, 2, 3, 4, 5, 8, 10].map((k) => k * p).find((k) => k >= v);
};

// 하루 신규 CVE: 높음 이상과 그 외를 쌓은 막대
export function DailyChart({daily}) {
  const [tip, setTip] = useState(null);
  const top = nice(Math.max(...daily.map((d) => d[1])));
  const gap = Math.ceil(daily.length / 6);
  const cur = tip == null ? null : daily[tip];
  return (
    <figure className="bars" onMouseLeave={() => setTip(null)}>
      <figcaption>
        <span><i className="dot hi" />높음 이상</span><span><i className="dot lo" />그 외·미평가</span>
        <output>{cur ? `${md(cur[0])}  전체 ${num(cur[1])}건, 심각 ${num(cur[2])}건, 높음 ${num(cur[3])}건` : '막대를 가리키면 하루 건수가 나온다'}</output>
      </figcaption>
      <div className="plot">
        {[1, 0.5, 0].map((f) => <div key={f} className="grid" style={{bottom: `${f * 100}%`}}><em className="n">{num(top * f)}</em></div>)}
        <div className="cols">
          {daily.map((d, i) => {
            const hi = d[2] + d[3];
            return (
              <button type="button" key={d[0]} className={tip === i ? 'on' : ''} onMouseEnter={() => setTip(i)} onFocus={() => setTip(i)} onClick={() => setTip(i)}
                aria-label={`${md(d[0])} 전체 ${d[1]}건, 높음 이상 ${hi}건`} tabIndex={i === daily.length - 1 || tip === i ? 0 : -1}
                onKeyDown={(e) => {
                  const n = e.key === 'ArrowLeft' ? i - 1 : e.key === 'ArrowRight' ? i + 1 : -1;
                  if (n >= 0 && n < daily.length) { e.preventDefault(); e.currentTarget.parentNode.children[n].focus(); }
                }}>
                <span className="lo" style={{height: `${((d[1] - hi) / top) * 100}%`}} />
                <span className="hi" style={{height: `${(hi / top) * 100}%`}} />
              </button>
            );
          })}
        </div>
      </div>
      <div className="xax" aria-hidden="true">
        {daily.map((d, i) => ((daily.length - 1 - i) % gap === 0 ? <span key={d[0]} style={{left: `${((i + 0.5) / daily.length) * 100}%`}}>{md(d[0])}</span> : null))}
      </div>
    </figure>
  );
}

export function MonthChart({data}) {
  const top = Math.max(...data.map((d) => d[1]), 1);
  return (
    <div className="months" role="img" aria-label={data.map((d) => `${d[0]} ${d[1]}건`).join(', ')}>
      {data.map((d, i) => (
        <div key={d[0]} className={i === data.length - 1 ? 'cur' : ''}>
          <b className="n">{d[1]}</b><i style={{height: `${(d[1] / top) * 100}px`}} /><span>{Number(d[0].slice(5))}월</span>
        </div>
      ))}
    </div>
  );
}

import {useMemo, useRef, useState} from 'react';
import {PERIOD, PRI, SEV, FLAG, addDays, days, dueState, dueText, kday, kst, md, notYet, periodStart, num, pct, target, today} from './lib.js';

// 다른 사이트로 나가는 링크: 새 탭으로 열고 바깥 화살표를 붙인다
export const Ext = ({children, className = '', rel = 'noopener', ...p}) => (
  <a {...p} target="_blank" rel={rel} className={`ext ${className}`.trim()}>{children}
    <svg viewBox="0 0 12 12" aria-hidden="true"><path d="M4.5 2h-2A1.5 1.5 0 0 0 1 3.5v6A1.5 1.5 0 0 0 2.5 11h6A1.5 1.5 0 0 0 10 9.5v-2M7 1h4v4M11 1 5.5 6.5" /></svg>
    <span className="vh"> (새 탭에서 열림)</span></a>
);

export const Pri = ({p}) => <span className={`pri p${p}`}>{PRI[p].name}</span>;
export const Score = ({s, sev}) => s == null ? <span className="dim">없음</span>
  : <span className={`score s${sev}`} title={SEV[sev]}>{s.toFixed(1)}</span>;

export const Wait = ({error, what = '데이터를'}) => error
  ? <div className="empty" role="alert"><p>{what} 불러오지 못했습니다. 네트워크 연결을 확인하고 새로고침해 주세요.</p>
      <button type="button" onClick={() => window.location.reload()}>새로고침</button></div>
  : <div className="empty" aria-live="polite"><p>불러오는 중입니다</p></div>;

export function Panel({id, title, note, side, className = '', children}) {
  return (
    <section className={`panel ${className}`} aria-labelledby={id}>
      <header><div><h2 id={id}>{title}</h2>{note ? <p>{note}</p> : null}</div>{side}</header>
      {children}
    </section>
  );
}

export const Seg = ({label, value, options, onChange}) => (
  <div className="seg" role="group" aria-label={label}>
    {options.map(([v, n]) => <button type="button" key={v} aria-pressed={value === v} onClick={() => onChange(v)}>{n}</button>)}
  </div>
);

export function Marks({flags}) {
  return (
    <span className="marks">
      {flags & FLAG.kev ? <span className="mk kev">KEV</span> : null}
      {flags & FLAG.ransom ? <span className="mk hot">랜섬웨어</span> : null}
      {flags & FLAG.poc ? <span className="mk">공개 PoC</span> : null}
      {flags & FLAG.news ? <span className="mk">News</span> : null}
    </span>
  );
}

const DATE = {seen: ['확인일', 'seen'], pub: ['공개일', 'pub'], added: ['KEV 등재일', 'added']};

export function Table({rows, showDate = 'pub'}) {
  const [label, key] = DATE[showDate];
  return (
    <div className="scroll">
      <table className="list">
        <thead><tr>
          <th scope="col">등급</th><th scope="col">취약점</th>
          <th scope="col">CVSS</th><th scope="col">EPSS</th><th scope="col">{label}</th>
        </tr></thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.id}>
              <td><Pri p={r.pri} /></td>
              <td className="what">
                <a href={`#/${r.id}`}><b>{target(r.vendor, r.product) || r.id}</b>{r.type ? <span>{r.type}</span> : null}</a>
                <div className="sub"><span className="id">{r.id}</span><Marks flags={r.flags} /><span className="ttl" lang={r.ko ? undefined : 'en'}>{r.ko || r.title}</span></div>
              </td>
              <td data-l="CVSS"><Score s={r.score} sev={r.sev} /></td>
              <td data-l="EPSS">{r.epss == null ? <span className="dim">없음</span> : <span className="epss"><b>{pct(r.epss)}</b><i><u style={{width: `${Math.max(2, r.epss * 100)}%`}} /></i></span>}</td>
              <td className="n" data-l={label}>{r[key].slice(2).replaceAll('-', '.')}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

const FreshRow = ({r, t}) => (
  <li><a href={`#/${r.id}`}>
    <Pri p={r.pri} />
    <span className="fr-what">
      <span className="fr-name"><b>{target(r.vendor, r.product) || r.id}</b>{r.type ? <span>{r.type}</span> : null}</span>
      <span className="fr-sub"><span className="id">{r.id}</span><Marks flags={r.flags} /><span className="ttl" lang={r.ko ? undefined : 'en'}>{r.ko || r.title}</span></span>
    </span>
    <span className="fr-num"><small>CVSS</small><Score s={r.score} sev={r.sev} /></span>
    <span className="fr-num"><small>EPSS</small>{r.epss == null ? <span className="dim">대기</span> : <b className="n">{pct(r.epss)}</b>}</span>
    <span className={`fr-due due-left ${r.due ? dueState(r.due) : ''}`}>{r.due ? <b>{dueText(r.due)}</b> : <span className="dim n">{r.seen === t ? '오늘 확인' : `${md(r.seen)} 확인`}</span>}</span>
  </a></li>
);

// 새로 확인된 취약점: 왼쪽에서 기간을 고르면 오른쪽 목록이 바뀐다
export function Fresh({rows, queue, fetchedAt}) {
  const t = today();
  const sets = useMemo(() => Object.keys(PERIOD).map((p) => {
    const from = periodStart(p, t), list = rows.filter((r) => r.seen >= from && r.seen <= t);
    return {p, from, list, n1: list.filter((r) => r.pri === 1).length, n2: list.filter((r) => r.pri === 2).length};
  }), [rows, t]);
  const [tab, setTab] = useState(() => (sets.find((s) => s.list.length) ?? sets[0]).p);
  const [pri, setPri] = useState(0);
  const cur = sets.find((s) => s.p === tab);
  const wait = sets[0].list.length ? '' : notYet(fetchedAt, t);
  const list = cur.list.filter((r) => !pri || r.pri === pri);
  const MAX = 7;
  // 목록이 짧으면 곧 기한이 오는 KEV로 자리를 채운다
  const next = pri ? [] : queue.filter((r) => r.due >= t && !list.some((x) => x.id === r.id)).slice(0, Math.max(0, 6 - list.length));
  const range = (s) => s.p === 'day' ? kday(t, {weekday: 'short'}) : s.from === t ? `${kday(t)}부터` : `${md(s.from)} ~ ${md(t)}`;
  const move = (e, i) => {
    const d = {ArrowDown: 1, ArrowRight: 1, ArrowUp: -1, ArrowLeft: -1}[e.key];
    if (!d) return;
    e.preventDefault();
    const n = (i + d + sets.length) % sets.length;
    setTab(sets[n].p);
    e.currentTarget.parentNode.children[n].focus();
  };
  return (
    <section className="fresh" aria-labelledby="h-fresh">
      <div className="fresh-side">
        <h2 id="h-fresh">새로 확인된 취약점</h2>
        <p>즉시·우선 등급에 새로 오른 항목입니다. 한국 시간 기준이며, 한 주는 월요일부터 셉니다.</p>
        <div role="tablist" aria-label="기간" className="fresh-tabs">
          {sets.map((s, i) => (
            <button key={s.p} type="button" role="tab" id={`tab-${s.p}`} aria-selected={tab === s.p} aria-controls="fresh-list" tabIndex={tab === s.p ? 0 : -1}
              onClick={() => setTab(s.p)} onKeyDown={(e) => move(e, i)}>
              <span className="ft-top"><b>{PERIOD[s.p]}</b><small>{range(s)}</small></span>
              {wait && s.p === 'day' ? <><span className="ft-wait">수집 전</span><span className="ft-note">{wait}</span></> : <>
              <span className="ft-num n">{num(s.list.length)}<i>건</i></span>
              <span className="ft-bar" aria-hidden="true">{s.n1 ? <i className="b1" style={{flexGrow: s.n1}} /> : null}{s.n2 ? <i className="b2" style={{flexGrow: s.n2}} /> : null}</span>
              <span className="ft-key"><span><i className="dot b1" />즉시 {s.n1}</span><span><i className="dot b2" />우선 {s.n2}</span></span></>}
            </button>
          ))}
        </div>
      </div>
      <div className="fresh-main" role="tabpanel" id="fresh-list" aria-labelledby={`tab-${tab}`}>
        <div className="fresh-head">
          <h3>{PERIOD[tab]} 확인된 취약점 {wait && tab === 'day' ? null : <b className="n">{num(list.length)}</b>}</h3>
          <Seg label="등급" value={pri} options={[[0, '전체'], [1, `즉시 ${cur.n1}`], [2, `우선 ${cur.n2}`]]} onChange={setPri} />
        </div>
        {list.length ? <ul>
          {list.slice(0, MAX).map((r) => <FreshRow key={r.id} r={r} t={t} />)}
        </ul> : wait && tab === 'day' ? (
          <div className="fresh-none"><b>{wait}</b>
            <p>{fetchedAt ? `마지막 수집은 ${kst(fetchedAt)}입니다. ` : ''}수집이 끝나면 오늘 확인된 취약점이 여기에 나옵니다.</p></div>
        ) : (
          <div className="fresh-none"><b>{PERIOD[tab]} 새로 확인된 {pri ? `${PRI[pri].name} 등급` : ''} 취약점이 없습니다</b>
            <p>하루 네 번 새로 수집합니다. 다른 기간이나 아래 조치 기한을 확인해 주세요.</p></div>
        )}
        {next.length ? <><h4>이어서 챙길 조치 기한</h4><ul>{next.map((r) => <FreshRow key={r.id} r={r} t={t} />)}</ul></> : null}
        {list.length > MAX ? <a className="more" href={`#/list?seen=${tab}${pri ? `&pri=${pri}` : ''}`}>{PERIOD[tab]} {num(list.length)}건 모두 보기</a> : null}
      </div>
    </section>
  );
}

// 조치 기한표: KEV 등재일부터 기한까지를 막대로, 오늘을 세로 띠로 그린다
export function DueChart({rows}) {
  const [all, setAll] = useState(false);
  const FOLD = 12;
  const t = today();
  const sorted = [...rows].sort((a, b) => {
    const x = days(t, a.due), y = days(t, b.due);
    if ((x < 0) !== (y < 0)) return x < 0 ? 1 : -1;
    return x < 0 ? y - x : x - y;
  });
  const shown = all ? sorted : sorted.slice(0, FOLD);
  const min = shown.reduce((m, r) => (r.added < m ? r.added : m), addDays(t, -7));
  const max = shown.reduce((m, r) => (r.due > m ? r.due : m), addDays(t, 7));
  const span = days(min, max) + 1;
  const x = (d) => `${(days(min, d) / span) * 100}%`;
  const step = span > 45 ? 14 : span > 18 ? 7 : 3;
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
                <span className={`due-left ${s}`}><b>{dueText(r.due)}</b></span>
              </a>
            </li>
          );
        })}
      </ol>
      {sorted.length > FOLD ? <button type="button" className="more" onClick={() => setAll(!all)}>{all ? '접기' : `${sorted.length - FOLD}건 더 보기`}</button> : null}
    </div>
  );
}

// 전체에서 지금 조치할 것까지 좁혀지는 흐름. 폭은 건수의 0.3제곱에 비례한다
export function Funnel({counts, days: n}) {
  const [p1, p2, p3, p4, p0] = counts;
  const total = p1 + p2 + p3 + p4 + p0;
  const steps = [
    {k: 'all', name: '공개된 CVE', desc: `최근 ${n}일 전체`, v: total, to: `#/list?all=1&days=${n}`},
    {k: 'plan', name: '살펴볼 것', desc: '계획 등급 이상', v: p1 + p2 + p3, to: `#/list?pri=1,2,3&days=${n}`},
    {k: 'high', name: '앞당겨 볼 것', desc: '우선 등급 이상', v: p1 + p2, to: `#/list?pri=1,2&days=${n}`},
    {k: 'now', name: '지금 조치', desc: '실제 악용 확인', v: p1, to: `#/list?pri=1&days=${n}`},
  ];
  const H = 100;
  const h = steps.map((s) => Math.max(5, (s.v / total) ** 0.3 * H));
  // 각 단계는 평평하게, 경계에서만 부드럽게 좁아진다
  const W = 100 / steps.length, e = W * 0.3;
  const edge = (sign) => h.map((x, i) => {
    const y = H / 2 + (sign * x) / 2, x0 = i * W, x1 = (i + 1) * W;
    const next = h[i + 1] == null ? null : H / 2 + (sign * h[i + 1]) / 2;
    return {x0, x1, y, next};
  });
  const up = edge(-1), dn = edge(1);
  let d = `M0 ${up[0].y}`;
  up.forEach((p) => { d += p.next == null ? ` L${p.x1} ${p.y}` : ` L${p.x1 - e} ${p.y} C${p.x1} ${p.y} ${p.x1} ${p.next} ${p.x1 + e} ${p.next}`; });
  [...dn].reverse().forEach((p, i, a) => {
    if (i === 0) d += ` L${p.x1} ${p.y}`;
    const prev = a[i + 1];
    d += prev ? ` L${p.x0 + e} ${p.y} C${p.x0} ${p.y} ${p.x0} ${prev.y} ${p.x0 - e} ${prev.y}` : ` L0 ${p.y} Z`;
  });
  return (
    <div className="funnel">
      <svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">
        <defs><linearGradient id="fg" x1="0" x2="1"><stop offset=".2" className="g0" /><stop offset=".3" className="g1" /><stop offset=".455" className="g1" /><stop offset=".545" className="g2" /><stop offset=".705" className="g2" /><stop offset=".795" className="g3" /></linearGradient></defs>
        <path d={d} fill="url(#fg)" />
      </svg>
      <ol>{steps.map((s, i) => (
        <li key={s.k}><a href={s.to} className={`f-${s.k}`}><span>{s.name}</span><b className="n">{num(s.v)}</b>
          <small>{s.desc}{i ? <em className="n">{((s.v / total) * 100).toFixed(s.v / total < 0.01 ? 2 : 1)}%</em> : null}</small></a></li>
      ))}</ol>
    </div>
  );
}

// 조치 기한 달력: 지난주부터 다음 주까지 3주. 날짜를 고르면 아래에 항목이 나온다
export function DueCalendar({rows}) {
  const t = today(), from = addDays(periodStart('week', t), -7);
  const cells = Array.from({length: 21}, (_, i) => { const d = addDays(from, i); return {d, list: rows.filter((r) => r.due === d)}; });
  const [sel, setSel] = useState(() => (cells.find((c) => c.d >= t && c.list.length) ?? cells.find((c) => c.d === t)).d);
  const cur = cells.find((c) => c.d === sel);
  return (
    <div className="cal">
      <div className="cal-h" aria-hidden="true">{['월', '화', '수', '목', '금', '토', '일'].map((x) => <span key={x}>{x}</span>)}</div>
      <div className="cal-g">
        {cells.map((c) => (
          <button type="button" key={c.d} disabled={!c.list.length} aria-pressed={sel === c.d} onClick={() => setSel(c.d)}
            className={`${c.list.length ? dueState(c.d) : ''}${c.d === t ? ' now' : ''}`}
            aria-label={`${kday(c.d)} 기한 ${c.list.length}건`}><small>{Number(c.d.slice(8))}</small>{c.list.length ? <b>{c.list.length}</b> : null}</button>
        ))}
      </div>
      <div className="cal-d" aria-live="polite">{cur.list.length ? <><b>{md(cur.d)} {dueText(cur.d)}</b>
        {cur.list.slice(0, 2).map((r) => <a key={r.id} href={`#/${r.id}`}>{target(r.vendor, r.product)}</a>)}
        {cur.list.length > 2 ? <span className="dim">외 {cur.list.length - 2}건</span> : null}</> : <span className="dim">3주 안에 기한이 있는 항목이 없습니다</span>}</div>
    </div>
  );
}

// 추세: 최근 12주의 작은 면 그래프와 이번 값
export function Trend({href, label, values, note, prev, tone}) {
  const top = Math.max(...values, 1), last = values.at(-1), n = values.length;
  const pt = values.map((v, i) => [(i / (n - 1)) * 100, 36 - (v / top) * 32]);
  const line = pt.map(([x, y], i) => `${i ? 'L' : 'M'}${x.toFixed(2)} ${y.toFixed(2)}`).join('');
  const diff = prev ? Math.round(((last - prev) / prev) * 100) : null;
  return (
    <a className={`trend ${tone}`} href={href}>
      <span className="tr-l">{label}</span>
      <span className="tr-v"><b className="n">{num(last)}</b>{diff == null ? null : <em>{diff === 0 ? '전주와 같음' : `전주보다 ${Math.abs(diff)}% ${diff < 0 ? '감소' : '증가'}`}</em>}</span>
      <span className="tr-c"><svg viewBox="0 0 100 40" preserveAspectRatio="none" role="img" aria-label={`최근 ${n}주: ${values.join(', ')}`}><path className="ar" d={`${line}L100 40L0 40Z`} /><path className="ln" d={line} vectorEffect="non-scaling-stroke" /></svg><i style={{top: `${(pt.at(-1)[1] / 40) * 100}%`}} /></span>
      <small>{note}</small>
    </a>
  );
}

// 벤더마다 언제 KEV에 올랐는지: 원 크기는 그 주의 건수
export function VendorDots({rows, to}) {
  const t = today(), n = rows[0]?.[1].length ?? 0;
  return (
    <div className="vdots">
      <ul>{rows.map(([name, w]) => (
        <li key={name}><a href={to(name)} aria-label={`${name} ${w.reduce((a, b) => a + b, 0)}건`}><span>{name}</span>
          <span className="vd-t" aria-hidden="true">{w.map((c, i) => <i key={i} title={c ? `${md(addDays(t, -7 * (n - i) + 1))}부터 한 주 ${c}건` : undefined}>{c ? <u style={{width: 7 + Math.min(c, 5) * 2.6, height: 7 + Math.min(c, 5) * 2.6, opacity: 0.45 + (i / n) * 0.55}} /> : null}</i>)}</span>
          <b className="n">{w.reduce((a, b) => a + b, 0)}</b></a></li>
      ))}</ul>
      <div className="vd-x" aria-hidden="true"><span>12주 전</span><span>이번 주</span></div>
    </div>
  );
}

// 매월 둘째 화요일. Microsoft 등 여러 벤더의 정기 업데이트 날
const patchDay = (d) => { const x = new Date(`${d}T00:00:00Z`); return x.getUTCDay() === 2 && x.getUTCDate() > 7 && x.getUTCDate() < 15; };

const nice = (v) => {
  const p = 10 ** Math.floor(Math.log10(v || 1));
  return [1, 1.5, 2, 3, 4, 5, 8, 10].map((k) => k * p).find((k) => k >= v);
};

// 하루 신규 CVE: 심각, 높음, 그 외를 쌓은 막대
export function DailyChart({daily: all, span}) {
  const daily = all.slice(-span);
  // 7일 평균. 집계 중인 마지막 날은 뺀다
  const avg = daily.slice(0, -1).map((_, i) => { const k = all.length - span + i, w = all.slice(Math.max(0, k - 6), k + 1); return w.reduce((x, y) => x + y[1], 0) / w.length; });
  const [tip, setTip] = useState(null);
  const top = nice(Math.max(...daily.map((d) => d[1])));
  const gap = Math.ceil(daily.length / 6);
  const cur = tip == null ? null : daily[tip];
  const at = tip == null ? 0 : ((tip + 0.5) / daily.length) * 100;
  return (
    <div className="bars" onMouseLeave={() => setTip(null)}>
      <div className="key"><span><i className="dot cr" />심각</span><span><i className="dot hi" />높음</span><span><i className="dot lo" />그 외, 미평가</span><span><i className="dash-ln" />7일 평균</span></div>
      <div className="plot">
        {[1, 0.5, 0].map((f) => <div key={f} className="grid" style={{bottom: `${f * 100}%`}}><em>{num(top * f)}</em></div>)}
        <div className="cols">
          {daily.map((d, i) => {
            const rest = d[1] - d[2] - d[3];
            return (
              <button type="button" key={d[0]} className={tip === i ? 'on' : ''} onMouseEnter={() => setTip(i)} onFocus={() => setTip(i)} onBlur={() => setTip(null)} onClick={() => setTip(i)}
                aria-label={`${md(d[0])} 전체 ${d[1]}건, 심각 ${d[2]}건, 높음 ${d[3]}건`} tabIndex={i === daily.length - 1 || tip === i ? 0 : -1}
                onKeyDown={(e) => {
                  const n = e.key === 'ArrowLeft' ? i - 1 : e.key === 'ArrowRight' ? i + 1 : -1;
                  if (n >= 0 && n < daily.length) { e.preventDefault(); e.currentTarget.parentNode.children[n].focus(); }
                }}>
                <span className="lo" style={{height: `${(rest / top) * 100}%`}} />
                <span className="hi" style={{height: `${(d[3] / top) * 100}%`}} />
                <span className="cr" style={{height: `${(d[2] / top) * 100}%`}} />
              </button>
            );
          })}
        </div>
        {daily.map((d, i) => patchDay(d[0]) ? <div key={d[0]} className="pday" style={{left: `${((i + 0.5) / daily.length) * 100}%`, bottom: `${(d[1] / top) * 100}%`}}>패치 화요일</div> : null)}
        <svg className="avg" viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true"><path vectorEffect="non-scaling-stroke" d={avg.map((v, i) => `${i ? 'L' : 'M'}${(((i + 0.5) / daily.length) * 100).toFixed(2)} ${(100 - (v / top) * 100).toFixed(2)}`).join('')} /></svg>
        {cur ? <div className={`tip ${at > 70 ? 'l' : at < 30 ? 'r' : ''}`} style={{left: `${at}%`}} aria-hidden="true">
          <b>{md(cur[0])}</b><dl><div><dt>전체</dt><dd>{num(cur[1])}</dd></div><div><dt><i className="dot cr" />심각</dt><dd>{num(cur[2])}</dd></div><div><dt><i className="dot hi" />높음</dt><dd>{num(cur[3])}</dd></div></dl></div> : null}
      </div>
      <div className="xax" aria-hidden="true">
        {daily.map((d, i) => ((daily.length - 1 - i) % gap === 0 ? <span key={d[0]} style={{left: `${((i + 0.5) / daily.length) * 100}%`}}>{md(d[0])}</span> : null))}
      </div>
    </div>
  );
}

export function MonthChart({data}) {
  const top = Math.max(...data.map((d) => d[1]), 1);
  return (
    <div className="months" role="img" aria-label={data.map((d) => `${d[0]} ${d[1]}건`).join(', ')}>
      {data.map((d, i) => (
        <div key={d[0]} className={i === data.length - 1 ? 'cur' : ''} title={`${d[0]} ${d[1]}건`}>
          <b>{d[1]}</b><i style={{height: `${(d[1] / top) * 78}%`}} /><span>{Number(d[0].slice(5))}</span>
        </div>
      ))}
    </div>
  );
}

// 이름과 건수를 막대로. to가 있으면 목록으로 이어진다
export function Rank({rows, to}) {
  const max = Math.max(...rows.map((r) => r[1]), 1);
  return (
    <ul className="rank">
      {rows.map(([name, n]) => (
        <li key={name}><a href={to(name)}><span>{name}</span><b className="n">{num(n)}</b><i><u style={{width: `${(n / max) * 100}%`}} /></i></a></li>
      ))}
    </ul>
  );
}

// CVSS(가로)와 EPSS(세로, 로그) 산점도
const LO = 0.0005;
const yOf = (e) => (1 - (Math.log10(Math.max(e, LO)) - Math.log10(LO)) / -Math.log10(LO)) * 100;
const X0 = 2;
const xOf = (s) => ((Math.max(s, X0) - X0) / (10 - X0)) * 100;
export function Matrix({points}) {
  const box = useRef(null);
  const [hit, setHit] = useState(null);
  const pts = useMemo(() => points.map(([id, name, s, e, p]) => ({id, name, s, e, p, x: xOf(s), y: yOf(e)})).sort((a, b) => b.p - a.p), [points]);
  const near = (ev) => {
    const r = box.current.getBoundingClientRect();
    const mx = ev.clientX - r.left, my = ev.clientY - r.top;
    let best = null, bd = 18 * 18;
    for (const q of pts) {
      const d = (q.x / 100 * r.width - mx) ** 2 + (q.y / 100 * r.height - my) ** 2;
      if (d < bd) { bd = d; best = q; }
    }
    return best;
  };
  return (
    <div className="matrix">
      <div className="key"><span><i className="dot b1" />즉시</span><span><i className="dot b2" />우선</span><span><i className="dot zn" />CVSS 7 이상, EPSS 10% 이상</span><span className="dim">점을 누르면 상세 화면이 열립니다</span></div>
      <div className={`mplot${hit ? ' hit' : ''}`} ref={box} onMouseMove={(e) => setHit(near(e))} onMouseLeave={() => setHit(null)}
        onClick={(e) => { const q = near(e); if (q) window.location.hash = `#/${q.id}`; }}>
        <div className="zone" style={{left: `${xOf(7)}%`, height: `${yOf(0.1)}%`}} />
        {[1, 0.5, 0.1, 0.01, 0.001].map((e) => <div key={e} className="gl h" style={{top: `${yOf(e)}%`}}><em>{e * 100}%</em></div>)}
        {[2, 3, 4, 5, 6, 7, 8, 9, 10].map((s) => <div key={s} className="gl v" style={{left: `${xOf(s)}%`}}><em>{s}</em></div>)}
        <svg role="img" aria-label={`즉시·우선 등급 CVE ${points.length}건의 CVSS와 EPSS 분포. 같은 내용은 취약점 목록에서 볼 수 있습니다.`}>
          {pts.map((q) => <circle key={q.id} cx={`${q.x}%`} cy={`${q.y}%`} r={q === hit ? 6 : 3.6} className={`c${q.p}${q === hit ? ' on' : ''}`} />)}
        </svg>
        {hit ? <div className={`tip ${hit.x > 65 ? 'l' : 'r'}`} style={{left: `${hit.x}%`, top: `${Math.min(hit.y, 66)}%`}} aria-hidden="true">
          <b>{hit.name || hit.id}</b><span>{hit.id}</span><dl><div><dt>CVSS</dt><dd>{hit.s.toFixed(1)}</dd></div><div><dt>EPSS</dt><dd>{pct(hit.e)}</dd></div></dl></div> : null}
      </div>
      <div className="mx">CVSS 심각도</div>
    </div>
  );
}

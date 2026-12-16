import {useEffect, useMemo, useRef, useState} from 'react';
import {FLAG, PERIOD, PRI, PRI_ORDER, SEV, addDays, load, num, periodStart, toObj, useData} from './lib.js';
import {Ext, Table, Wait} from './parts.jsx';

const PAGE = 50;
const TOGGLES = [['kev', 'KEV 등재'], ['ransom', '랜섬웨어 사용'], ['poc', '공개 PoC'], ['news', 'News에서 다룸']];

export default function List({query}) {
  const get = (k, d = '') => query.get(k) ?? d;
  const set = (patch) => {
    const q = new URLSearchParams(query);
    Object.entries({page: '', ...patch}).forEach(([k, v]) => (v ? q.set(k, v) : q.delete(k)));
    const s = q.toString();
    window.location.replace(`#/list${s ? `?${s}` : ''}`);
  };
  const pri = get('pri').split(',').filter(Boolean).map(Number);
  // 3·4·정보 부족 등급은 전체 파일에만 있으므로 선택하면 자동으로 전체를 연다
  const full = get('all') === '1' || pri.some((p) => ![1, 2].includes(p));

  const {data: dash} = useData('dash.json');
  const {data: main, error} = useData('list/main.json');
  const [rest, setRest] = useState(null);
  const [restErr, setRestErr] = useState(null);
  useEffect(() => {
    if (!full || !dash || rest) return;
    Promise.all(dash.months.map((m) => load(`list/${m.m}.json`)))
      .then((fs) => setRest(fs.flatMap((f) => f.rows.map((r) => toObj(f.cols, r)))), setRestErr);
  }, [full, dash, rest]);
  const base = useMemo(() => main?.rows.map((r) => toObj(main.cols, r)), [main]);

  // 입력은 바로 보이고 주소 반영은 잠시 뒤에 한다
  const [text, setText] = useState(get('q'));
  const timer = useRef();
  useEffect(() => { setText(get('q')); }, [query.get('q')]); // eslint-disable-line
  const type = (v) => { setText(v); clearTimeout(timer.current); timer.current = setTimeout(() => set({q: v.trim()}), 250); };
  useEffect(() => () => clearTimeout(timer.current), []);

  const sort = get('sort', get('seen') ? 'seen' : 'pri'), sev = get('sev'), span = Number(get('days', '0')), page = Number(get('page', '1'));
  const waiting = full && !rest;
  const hits = useMemo(() => {
    if (!base || waiting) return null;
    const words = get('q').toLowerCase().split(/\s+/).filter(Boolean);
    const since = span ? addDays(new Date().toISOString().slice(0, 10), -(span - 1)) : '';
    const seen = PERIOD[get('seen')] ? periodStart(get('seen')) : '';
    const on = TOGGLES.filter(([k]) => get(k) === '1').reduce((a, [k]) => a | FLAG[k], 0);
    const out = (full ? base.concat(rest) : base).filter((r) => {
      if (pri.length && !pri.includes(r.pri)) return false;
      if (sev && r.sev !== (sev === 'X' ? '' : sev)) return false;
      if (since && r.pub < since) return false;
      if (seen && r.seen < seen) return false;
      if ((r.flags & on) !== on) return false;
      if (words.length) {
        const s = `${r.id} ${r.vendor} ${r.product} ${r.type} ${r.title} ${r.ko}`.toLowerCase();
        return words.every((w) => s.includes(w));
      }
      return true;
    });
    const rank = (r) => (r.pri === 0 ? 5 : r.pri);
    const by = {
      pri: (a, b) => rank(a) - rank(b) || (b.added || b.pub).localeCompare(a.added || a.pub) || (b.epss ?? 0) - (a.epss ?? 0),
      seen: (a, b) => b.seen.localeCompare(a.seen) || rank(a) - rank(b) || (b.epss ?? 0) - (a.epss ?? 0),
      pub: (a, b) => b.pub.localeCompare(a.pub) || rank(a) - rank(b),
      added: (a, b) => b.added.localeCompare(a.added) || b.pub.localeCompare(a.pub),
      epss: (a, b) => (b.epss ?? -1) - (a.epss ?? -1),
      score: (a, b) => (b.score ?? -1) - (a.score ?? -1) || rank(a) - rank(b),
    }[sort];
    return by ? out.sort(by) : out;
  }, [base, rest, query.toString(), waiting]); // eslint-disable-line

  if (!base) return <Wait error={error} what="목록을" />;
  const pages = hits ? Math.max(1, Math.ceil(hits.length / PAGE)) : 1;
  const cur = Math.min(Math.max(1, page), pages);
  const go = (p) => { set({page: p > 1 ? String(p) : ''}); document.getElementById('count').scrollIntoView({block: 'start'}); };
  const dirty = [...query.keys()].length > 0;
  const restN = dash ? dash.months.reduce((a, m) => a + m.n, 0) : 0;

  return (
    <>
      <section className="lead"><h1>취약점</h1>
        <p>기본 목록은 KEV 전체, 즉시·우선 등급, News에서 다룬 CVE {num(base.length)}건입니다. 최근 90일 전체로 넓히면 {num(restN)}건을 더 찾을 수 있습니다.</p></section>
      <div className="filters">
        <input type="search" value={text} onChange={(e) => type(e.target.value)} placeholder="CVE 번호, 제품, 벤더, 유형" aria-label="목록 안에서 검색" />
        <div className="chips" role="group" aria-label="우선순위">
          {PRI_ORDER.map((p) => (
            <button type="button" key={p} aria-pressed={pri.includes(p)} className={`c${p}`}
              onClick={() => set({pri: (pri.includes(p) ? pri.filter((x) => x !== p) : [...pri, p]).join(',')})}>{PRI[p].name}</button>
          ))}
        </div>
        <div className="chips" role="group" aria-label="조건">
          {TOGGLES.map(([k, n]) => <button type="button" key={k} aria-pressed={get(k) === '1'} onClick={() => set({[k]: get(k) === '1' ? '' : '1'})}>{n}</button>)}
        </div>
        <div className="sel">
          <label>심각도<select value={sev} onChange={(e) => set({sev: e.target.value})}>
            <option value="">전체</option>{['C', 'H', 'M', 'L'].map((s) => <option key={s} value={s}>{SEV[s]}</option>)}<option value="X">미평가</option></select></label>
          <label>확인 시기<select value={get('seen')} onChange={(e) => set({seen: e.target.value})}>
            <option value="">전체</option>{Object.entries(PERIOD).map(([k, n]) => <option key={k} value={k}>{n}</option>)}</select></label>
          <label>공개 기간<select value={String(span)} onChange={(e) => set({days: e.target.value === '0' ? '' : e.target.value})}>
            <option value="0">전체</option><option value="7">최근 7일</option><option value="30">최근 30일</option><option value="90">최근 90일</option></select></label>
          <label>정렬<select value={sort} onChange={(e) => set({sort: e.target.value})}>
            <option value="pri">우선순위</option><option value="seen">확인일</option><option value="added">KEV 등재일</option><option value="pub">공개일</option><option value="epss">EPSS</option><option value="score">CVSS</option></select></label>
          <label className="chk"><input type="checkbox" checked={full} disabled={full && get('all') !== '1'} onChange={(e) => set({all: e.target.checked ? '1' : ''})} />최근 90일 전체에서 찾기</label>
        </div>
      </div>
      <div className="count" id="count" aria-live="polite">
        {hits ? <b>{num(hits.length)}건</b> : restErr ? '전체 목록을 불러오지 못했습니다. 새로고침해 주세요.' : '최근 90일 전체를 불러오는 중입니다'}
        {dirty ? <button type="button" className="link" onClick={() => { window.location.replace('#/list'); }}>조건 초기화</button> : null}
      </div>
      {hits && hits.length ? <Table rows={hits.slice((cur - 1) * PAGE, cur * PAGE)} showDate={sort === 'added' || sort === 'seen' ? sort : 'pub'} /> : null}
      {hits && !hits.length ? (
        <div className="empty"><p>조건에 맞는 취약점이 없습니다.</p>
          {!full ? <button type="button" onClick={() => set({all: '1'})}>최근 90일 전체에서 찾기</button>
            : <p>90일보다 오래된 CVE는 KEV에 있거나 News에서 다룬 것만 담고 있습니다. 그 밖의 CVE는 <Ext href="https://www.cve.org/">CVE.org</Ext>에서 찾아보세요.</p>}</div>
      ) : null}
      {hits && pages > 1 ? (
        <nav className="pager" aria-label="쪽 이동">
          <button type="button" disabled={cur === 1} onClick={() => go(cur - 1)}>이전</button>
          <span className="n">{num(cur)} / {num(pages)}</span>
          <button type="button" disabled={cur === pages} onClick={() => go(cur + 1)}>다음</button>
        </nav>
      ) : null}
    </>
  );
}

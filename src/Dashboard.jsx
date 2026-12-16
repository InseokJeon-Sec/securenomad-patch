import {useMemo, useState} from 'react';
import {days, kst, num, pct, target, toObj, today, useData} from './lib.js';
import {DailyChart, DueChart, Ext, Matrix, MonthChart, Panel, PriorityBars, Rank, Seg, Table, Wait} from './parts.jsx';

const STATE = {ok: '정상', stale: '직전 데이터', missing: '수집 전'};
const q = encodeURIComponent;

export function Sources({sources}) {
  return (
    <ul className="src">{sources.map((s) => (
      <li key={s.id}><b>{s.name}</b><span className={`st ${s.state}`}>{STATE[s.state]}</span>
        <small className="n">{s.fetchedAt ? `${kst(s.fetchedAt)} 수집` : '아직 받은 자료 없음'}</small></li>
    ))}</ul>
  );
}

function Kpi({href, label, value, unit = '건', note, tone = ''}) {
  return <a className={`kpi ${tone}`} href={href}><span>{label}</span><b className="n">{num(value)}<i>{unit}</i></b><small>{note}</small></a>;
}

export default function Dashboard() {
  const {data: d, error} = useData('dash.json');
  const [span, setSpan] = useState(30);
  const [tab, setTab] = useState('kev');
  const v = useMemo(() => {
    if (!d) return null;
    const o = (r) => toObj(d.cols, r);
    // 오늘(UTC)은 집계 중이므로 어제까지 7일과 그 전 7일을 비교한다
    const full = d.daily.slice(0, -1), sum = (a) => a.reduce((n, x) => n + x[1], 0);
    const w1 = sum(full.slice(-7)), w0 = sum(full.slice(-14, -7));
    const queue = d.queue.map(o), t = today();
    return {queue, kev: d.kevRecent.map(o), watch: d.watch.map(o), rising: d.rising.map(([diff, was, r]) => ({diff, was, ...o(r)})),
      w1, w0, diff: w0 ? Math.round(((w1 - w0) / w0) * 100) : null,
      soon: queue.filter((r) => { const n = days(t, r.due); return n >= 0 && n <= 3; }).length};
  }, [d]);
  if (!d) return <Wait error={error} />;
  const t = d.totals, pr = d.priority, ok = d.sources.filter((s) => s.state === 'ok').length;
  return (
    <div className="dash">
      <div className="title">
        <h1>지금 조치할 취약점</h1>
        <p><span className={`st ${ok === d.sources.length ? 'ok' : 'stale'}`}>소스 {d.sources.length}개 중 {ok}개 정상</span><span>{kst(d.generatedAt)} 갱신</span></p>
      </div>

      <div className="kpis">
        <Kpi tone="t1" href="#/list?pri=1&days=90" label="실제 악용 확인" value={pr[0]} note={`최근 ${d.days}일 공개 CVE`} />
        <Kpi tone="t2" href="#/list?pri=2&days=90" label="악용 가능성 높음" value={pr[1]} note={`최근 ${d.days}일 공개 CVE`} />
        <Kpi href="#/list?kev=1&sort=added" label="3일 안에 조치 기한" value={v.soon} note="KEV, 오늘 포함" />
        <Kpi href="#/list?kev=1&sort=added" label="KEV 신규 등재" value={t.kev7} note={`최근 7일, 직전 7일 ${num(t.kev7prev)}건`} />
        <Kpi href="#/list?all=1&sort=pub" label="신규 CVE" value={v.w1} note={v.diff == null ? '어제까지 7일' : `어제까지 7일, 전주보다 ${Math.abs(v.diff)}% ${v.diff < 0 ? '감소' : '증가'}`} />
        <Kpi href="#/list?all=1&days=90" label="살펴본 CVE" value={t.window} note={`최근 ${d.days}일 공개분 전체`} />
      </div>

      <Panel id="h-new" className="w6" title="하루 신규 CVE" note="공개일 UTC 기준, 마지막 날은 집계 중"
        side={<Seg label="기간" value={span} options={[[30, '30일'], [90, '90일']]} onChange={setSpan} />}>
        <DailyChart key={span} daily={d.daily.slice(-span)} />
      </Panel>
      <Panel id="h-kevm" className="w3" title="월별 KEV 등재" note={`전체 ${num(t.kev)}건, 이번 달은 집계 중`}>
        <MonthChart data={d.kevMonthly} />
      </Panel>
      <Panel id="h-ven" className="w3" title="KEV에 많이 오른 벤더" note={`최근 ${d.days}일 ${num(t.kev90)}건 기준`}>
        <Rank rows={d.vendors.slice(0, 6)} to={(n) => `#/list?kev=1&sort=added&q=${q(n)}`} />
      </Panel>

      <Panel id="h-due" className="w8" title="KEV 조치 기한" note="막대는 등재일부터 기한까지입니다. 미국 연방기관 기준이므로 국내에서는 긴급도를 참고하는 용도로 봐주세요">
        {v.queue.length ? <DueChart rows={v.queue} /> : <p className="dim">최근 2주 안에 기한이 있는 항목이 없습니다.</p>}
      </Panel>
      <div className="w4 stack">
        <Panel id="h-pri" title="우선순위 분포" note={`최근 ${d.days}일 공개 CVE`} side={<a className="go" href="#/criteria">산정 기준</a>}>
          <PriorityBars counts={pr} total={t.window} />
        </Panel>
        <Panel id="h-rise" title="EPSS 급상승" note="7일 전보다 악용 확률이 많이 오른 CVE">
          {v.rising.length ? <ul className="rise">{v.rising.slice(0, 5).map((r) => (
            <li key={r.id}><a href={`#/${r.id}`}><span><b>{target(r.vendor, r.product)}</b><small>{r.id}</small></span>
              <em className="n">+{(r.diff * 100).toFixed(0)}%p</em><small className="n">{pct(r.was)}에서 {pct(r.epss)}</small></a></li>
          ))}</ul> : <p className="dim">비교할 지난주 점수가 없거나 크게 오른 CVE가 없습니다.</p>}
        </Panel>
      </div>

      <Panel id="h-first" className="w12" title="먼저 볼 취약점"
        note={tab === 'kev' ? '최근 KEV에 오른 순서' : 'KEV에는 없지만 EPSS와 공개 PoC로 볼 때 악용 가능성이 높은 최근 CVE'}
        side={<Seg label="목록" value={tab} options={[['kev', '악용 확인'], ['watch', '악용 전']]} onChange={setTab} />}>
        <Table rows={v[tab]} showDate={tab === 'kev' ? 'added' : 'pub'} />
        <a className="more" href={tab === 'kev' ? '#/list?kev=1&sort=added' : '#/list?pri=2&days=90'}>{tab === 'kev' ? `KEV ${num(t.kev)}건 모두 보기` : `우선 등급 ${num(pr[1])}건 모두 보기`}</a>
      </Panel>

      <Panel id="h-mx" className="w8" title="심각도와 악용 가능성" note={`즉시·우선 등급 중 두 점수가 모두 있는 ${num(d.points.length)}건. 세로축은 EPSS 로그 눈금`}>
        <Matrix points={d.points} />
      </Panel>
      <div className="w4 stack">
        <Panel id="h-type" title="많이 나온 취약점 유형" note="즉시·우선 등급 기준">
          <Rank rows={d.types.slice(0, 6)} to={(n) => `#/list?pri=1,2&days=90&q=${q(n)}`} />
        </Panel>
        <Panel id="h-nv" title="신규 CVE가 많은 벤더" note={`최근 ${d.days}일, 등급 무관`}>
          <Rank rows={d.newVendors.slice(0, 5)} to={(n) => `#/list?all=1&days=90&q=${q(n)}`} />
        </Panel>
      </div>

      <Panel id="h-news" className="w6" title="주간 보안 브리핑" note="SecureNomad 위키의 News에서 다룬 CVE를 연결했습니다" side={<a className="go" href="#/list?news=1">다룬 CVE 보기</a>}>
        <ul className="news">{d.news.map((n) => <li key={n.url}><Ext href={n.url}><span>{n.title}</span><small>CVE {n.n}건</small></Ext></li>)}</ul>
      </Panel>
      <Panel id="h-src" className="w6" title="수집 상태" note="수집에 실패한 소스는 직전 데이터로 보여드립니다">
        <Sources sources={d.sources} />
      </Panel>
    </div>
  );
}

import {useMemo, useState} from 'react';
import {days, kst, notYet, num, pct, target, toObj, today, useData} from './lib.js';
import {DailyChart, DueChart, Ext, Fresh, Matrix, MonthChart, Panel, DueCalendar, Funnel, Rank, Seg, Table, Trend, VendorDots, Wait} from './parts.jsx';
import {Latest} from './Reports.jsx';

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

export default function Dashboard() {
  const {data: d, error} = useData('dash.json');
  const [span, setSpan] = useState(30);
  const v = useMemo(() => {
    if (!d) return null;
    const o = (r) => toObj(d.cols, r);
    // 신규 CVE는 오늘(UTC)이 집계 중이므로 어제로 끝나는 7일 묶음 12개로 본다
    const full = d.daily.slice(0, -1).map((x) => x[1]);
    const cveWeeks = Array.from({length: 12}, (_, i) => full.slice(full.length - 7 * (12 - i), full.length - 7 * (11 - i)).reduce((a, b) => a + b, 0));
    const queue = d.queue.map(o), t = today();
    return {queue, fresh: d.fresh.map(o), watch: d.watch.map(o), rising: d.rising.map(([diff, was, r]) => ({diff, was, ...o(r)})),
      cveWeeks, kevAt: d.sources.find((s) => s.id === 'kev')?.fetchedAt, wait: notYet(d.sources.find((s) => s.id === 'kev')?.fetchedAt, t), now: d.fresh.map(o).filter((r) => r.seen === t),
      soon: queue.filter((r) => { const n = days(t, r.due); return n >= 0 && n <= 3; }).length};
  }, [d]);
  if (!d) return <Wait error={error} />;
  const t = d.totals, pr = d.priority, ok = d.sources.filter((s) => s.state === 'ok').length;
  return (
    <div className="dash">
      <div className="title">
        <div><h1>지금 조치할 취약점</h1>
          <p className="say">{v.now.length ? <>오늘 <b>{num(v.now.length)}건</b>이 새로 확인됐고</> : v.wait ? <>{v.wait}</> : <>오늘 새로 확인된 것은 없고</>}{v.wait && !v.now.length ? '. ' : ', '}3일 안에 조치 기한이 오는 취약점은 <b>{num(v.soon)}건</b>입니다.</p></div>
        <p className="stamp"><span className={`st ${ok === d.sources.length ? 'ok' : 'stale'}`}>소스 {d.sources.length}개 중 {ok}개 정상</span><span>{kst(d.generatedAt)} 갱신</span></p>
      </div>

      <div className="status">
        <section aria-labelledby="h-fun"><header><div><h2 id="h-fun">{num(t.window)}건에서 {num(pr[0])}건으로</h2><p>폭은 건수에 따라 좁아지며, 실제 비율보다 완만하게 그렸습니다</p></div><a className="go" href="#/criteria">산정 기준</a></header>
          <Funnel counts={pr} days={d.days} /></section>
        <section aria-labelledby="h-cal"><header><h2 id="h-cal">조치 기한</h2><p className="cal-k"><span><i className="dot b1" />지남</span><span><i className="dot b2" />3일 안</span><span><i className="dot b3" />이후</span></p></header><DueCalendar rows={v.queue} /></section>
        <section aria-labelledby="h-tr"><header><h2 id="h-tr">최근 12주 추세</h2></header>
          <div className="trends">
            <Trend tone="t-kev" href="#/list?kev=1&sort=added" label="KEV 등재" values={d.kevWeeks} prev={d.kevWeeks.at(-2)} note="오늘까지 7일" />
            <Trend tone="t-cve" href="#/list?all=1&sort=pub" label="신규 CVE" values={v.cveWeeks} prev={v.cveWeeks.at(-2)} note="어제까지 7일" />
          </div></section>
      </div>

      <Latest />

      <Fresh rows={v.fresh} queue={v.queue} fetchedAt={v.kevAt} />

      <Panel id="h-new" className="w6" title="하루 신규 CVE" note="공개일 UTC 기준, 마지막 날은 집계 중"
        side={<Seg label="기간" value={span} options={[[30, '30일'], [90, '90일']]} onChange={setSpan} />}>
        <DailyChart key={span} daily={d.daily} span={span} />
      </Panel>
      <Panel id="h-kevm" className="w3" title="월별 KEV 등재" note={`전체 ${num(t.kev)}건, 이번 달은 집계 중`}>
        <MonthChart data={d.kevMonthly} />
      </Panel>
      <Panel id="h-ven" className="w3" title="KEV에 오른 벤더와 시점" note="최근 12주. 원이 클수록 그 주에 많이 올랐습니다">
        <VendorDots rows={d.vendorWeeks} to={(n) => `#/list?kev=1&sort=added&q=${q(n)}`} />
      </Panel>

      <Panel id="h-due" className="w8" title="KEV 조치 기한" note="막대는 등재일부터 기한까지입니다. 미국 연방기관 기준이므로 국내에서는 긴급도를 참고하는 용도로 봐주세요">
        {v.queue.length ? <DueChart rows={v.queue} /> : <p className="dim">최근 2주 안에 기한이 있는 항목이 없습니다.</p>}
      </Panel>
      <div className="w4 stack">
        <Panel id="h-rise" title="EPSS 급상승" note="7일 전보다 악용 확률이 많이 오른 CVE">
          {v.rising.length ? <ul className="rise">{v.rising.slice(0, 5).map((r) => (
            <li key={r.id}><a href={`#/${r.id}`}><span><b>{target(r.vendor, r.product)}</b><small>{r.id}</small></span>
              <em className="n">+{(r.diff * 100).toFixed(0)}%p</em><small className="n">{pct(r.was)}에서 {pct(r.epss)}</small></a></li>
          ))}</ul> : <p className="dim">비교할 지난주 점수가 없거나 크게 오른 CVE가 없습니다.</p>}
        </Panel>
        <Panel id="h-type" title="많이 나온 취약점 유형" note="즉시·우선 등급 기준">
          <Rank rows={d.types.slice(0, 6)} to={(n) => `#/list?pri=1,2&days=90&q=${q(n)}`} />
        </Panel>
      </div>

      <Panel id="h-first" className="w12" title="악용 확인 전에 먼저 볼 취약점"
        note={`KEV에는 없지만 EPSS와 공개 PoC로 볼 때 악용 가능성이 높은 CVE입니다. 최근 ${d.days}일 공개분`}
        side={<a className="go" href="#/list?pri=2&days=90">우선 등급 {num(pr[1])}건 모두 보기</a>}>
        <Table rows={v.watch.slice(0, 5)} />
      </Panel>

      <Panel id="h-mx" className="w8" title="심각도와 악용 가능성" note={`즉시·우선 등급 중 두 점수가 모두 있는 ${num(d.points.length)}건. 세로축은 EPSS 로그 눈금`}>
        <Matrix points={d.points} />
      </Panel>
      <div className="w4 stack">
        <Panel id="h-nv" title="신규 CVE가 많은 벤더" note={`최근 ${d.days}일, 등급 무관`}>
          <Rank rows={d.newVendors.slice(0, 5)} to={(n) => `#/list?all=1&days=90&q=${q(n)}`} />
        </Panel>
        <Panel id="h-news" title="주간 보안 브리핑" note="SecureNomad 위키의 News에서 다룬 CVE를 연결했습니다" side={<a className="go" href="#/list?news=1">다룬 CVE 보기</a>}>
          <ul className="news">{d.news.map((n) => <li key={n.url}><Ext href={n.url}><span>{n.title.replace(/^주간 보안 브리핑 /, '')}</span><small>CVE {n.n}건</small></Ext></li>)}</ul>
        </Panel>
      </div>

      <Panel id="h-src" className="w12 wide" title="수집 상태" note="수집에 실패한 소스는 직전 데이터로 보여드립니다">
        <Sources sources={d.sources} />
      </Panel>
    </div>
  );
}

import {useMemo, useState} from 'react';
import {kst, num, toObj, useData} from './lib.js';
import {DailyChart, DueChart, MonthChart, PriorityBar, Table, Wait} from './parts.jsx';

const STATE = {ok: '정상', stale: '직전 데이터 사용', missing: '수집 전'};

export function Sources({sources}) {
  return (
    <div className="scroll"><table className="plain">
      <thead><tr><th scope="col">소스</th><th scope="col">상태</th><th scope="col">자료 기준</th><th scope="col">마지막 수집</th></tr></thead>
      <tbody>{sources.map((s) => (
        <tr key={s.id}><th scope="row">{s.name}</th><td><span className={`st ${s.state}`}>{STATE[s.state]}</span></td>
          <td className="n">{s.asOf ? (s.asOf.length === 10 ? s.asOf : kst(s.asOf)) : ''}</td><td className="n">{kst(s.fetchedAt)}</td></tr>
      ))}</tbody>
    </table></div>
  );
}

export default function Dashboard() {
  const {data: d, error} = useData('dash.json');
  const [span, setSpan] = useState(30);
  const v = useMemo(() => d && {
    queue: d.queue.map((r) => toObj(d.cols, r)), kev: d.kevRecent.map((r) => toObj(d.cols, r)),
    watch: d.watch.map((r) => toObj(d.cols, r)),
  }, [d]);
  if (!d) return <Wait error={error} />;
  const t = d.totals, pr = d.priority;
  const maxV = Math.max(...d.vendors.map((x) => x[1]), 1);
  return (
    <>
      <section className="lead">
        <h1>지금 조치할 취약점</h1>
        <p>최근 {d.days}일 동안 공개된 CVE {num(t.window)}건 가운데 실제 악용이 확인된 것은 <b>{num(pr[0])}건</b>, 악용 가능성이 높아 이어서 볼 것은 <b>{num(pr[1])}건</b>이다.</p>
        <p className="stamp">{kst(d.generatedAt)} 갱신</p>
      </section>

      <section aria-labelledby="h-due">
        <div className="sec"><h2 id="h-due">KEV 조치 기한</h2>
          <p>실제 악용이 확인돼 CISA가 기한을 정한 취약점이다. 막대는 등재일부터 기한까지다. 기한은 미국 연방기관 기준이며, 국내 조직에는 긴급도를 가늠하는 참고값이다.</p></div>
        {v.queue.length ? <DueChart rows={v.queue} /> : <p className="dim">최근 2주 안에 기한이 있는 항목이 없다.</p>}
      </section>

      <section aria-labelledby="h-pri">
        <div className="sec"><h2 id="h-pri">최근 {d.days}일 CVE의 우선순위</h2><p><a href="#/criteria">산정 기준</a>에 따라 다섯 단계로 나눴다. 이름을 누르면 해당 목록이 열린다.</p></div>
        <PriorityBar counts={pr} total={t.window} />
      </section>

      <section aria-labelledby="h-watch">
        <div className="sec"><h2 id="h-watch">악용 확인 전에 먼저 볼 것</h2><p>아직 KEV에 없지만 EPSS와 공개 PoC 여부로 볼 때 악용 가능성이 높은 최근 CVE다.</p></div>
        <Table rows={v.watch.slice(0, 6)} />
        <a className="more" href="#/list?pri=2&days=90">우선 등급 {num(pr[1])}건 모두 보기</a>
      </section>

      <section aria-labelledby="h-new">
        <div className="sec"><h2 id="h-new">하루 신규 CVE</h2>
          <p>최근 7일 동안 {num(t.new7)}건이 공개됐다. 날짜는 UTC 기준이며 마지막 날은 집계 중이다.</p>
          <div className="seg" role="group" aria-label="기간">
            {[30, 90].map((n) => <button type="button" key={n} aria-pressed={span === n} onClick={() => setSpan(n)}>{n}일</button>)}
          </div></div>
        <DailyChart key={span} daily={d.daily.slice(-span)} />
      </section>

      <div className="two">
        <section aria-labelledby="h-kevm">
          <div className="sec"><h2 id="h-kevm">월별 KEV 등재</h2><p>전체 {num(t.kev)}건, 최근 7일 {num(t.kev7)}건. 이번 달은 집계 중이다.</p></div>
          <MonthChart data={d.kevMonthly} />
        </section>
        <section aria-labelledby="h-ven">
          <div className="sec"><h2 id="h-ven">KEV에 많이 오른 벤더</h2><p>최근 {d.days}일 등재 건수. 제품 점유율과 점검 강도의 영향도 받는다.</p></div>
          <ul className="vend">{d.vendors.map(([name, n]) => (
            <li key={name}><a href={`#/list?kev=1&sort=added&q=${encodeURIComponent(name)}`}>{name}</a><i style={{width: `${(n / maxV) * 100}%`}} /><b className="n">{n}</b></li>
          ))}</ul>
        </section>
      </div>

      <div className="two">
        <section aria-labelledby="h-news">
          <div className="sec"><h2 id="h-news">주간 보안 브리핑</h2><p>SecureNomad 위키의 News에서 다룬 CVE를 이 사이트와 연결했다.</p></div>
          <ul className="news">{d.news.map((n) => <li key={n.url}><a href={n.url}>{n.title}</a><small>CVE {n.n}건</small></li>)}</ul>
        </section>
        <section aria-labelledby="h-src">
          <div className="sec"><h2 id="h-src">수집 상태</h2><p>소스 하나가 실패하면 직전 데이터를 쓰고 여기에 표시한다.</p></div>
          <Sources sources={d.sources} />
        </section>
      </div>
    </>
  );
}

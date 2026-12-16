import {useEffect, useState} from 'react';

export const PRI = {
  1: {name: '즉시', desc: '실제 악용 확인'},
  2: {name: '우선', desc: '악용 가능성 높음'},
  3: {name: '계획', desc: '심각도 또는 징후 있음'},
  4: {name: '관찰', desc: '뚜렷한 징후 없음'},
  0: {name: '정보 부족', desc: '평가 자료 없음'},
};
export const PRI_ORDER = [1, 2, 3, 4, 0];
export const SEV = {C: '심각', H: '높음', M: '보통', L: '낮음', N: '없음', '': '미평가'};
export const FLAG = {kev: 1, ransom: 2, triage: 4, poc: 8, news: 16};

const cache = new Map();
export function load(path) {
  if (!cache.has(path)) {
    const p = fetch(`./data/${path}`).then((r) => {
      if (!r.ok) throw Object.assign(new Error(`HTTP ${r.status}`), {status: r.status});
      return r.json();
    });
    p.catch(() => cache.delete(path));
    cache.set(path, p);
  }
  return cache.get(path);
}
export function useData(path) {
  const [s, set] = useState({});
  useEffect(() => {
    let on = true;
    set({});
    if (path) load(path).then((data) => on && set({data}), (error) => on && set({error}));
    return () => { on = false; };
  }, [path]);
  return s;
}

export const toObj = (cols, r) => Object.fromEntries(cols.map((c, i) => [c, r[i]]));
export const detailPath = (id) => {
  const [, y, n] = id.split('-');
  return `d/${y}/${Math.floor(Number(n) / 200)}.json`;
};

export const num = (n) => Number(n).toLocaleString('ko-KR');
export const pct = (e) => (e == null ? '' : e < 0.001 ? '0.1% 미만' : `${(e * 100).toFixed(e < 0.1 ? 1 : 0)}%`);
export const md = (d) => (d ? `${Number(d.slice(5, 7))}/${Number(d.slice(8, 10))}` : '');
export const today = () => new Intl.DateTimeFormat('sv-SE', {timeZone: 'Asia/Seoul'}).format(new Date());
export const days = (a, b) => Math.round((Date.parse(b) - Date.parse(a)) / 864e5);
export const addDays = (d, n) => new Date(Date.parse(d) + n * 864e5).toISOString().slice(0, 10);
// 오늘, 이번 주(월요일부터), 이번 달의 시작일. 모두 한국 시간
export const PERIOD = {day: '오늘', week: '이번 주', month: '이번 달'};
export const periodStart = (p, t = today()) => p === 'day' ? t
  : p === 'month' ? `${t.slice(0, 8)}01` : addDays(t, -((new Date(`${t}T00:00:00Z`).getUTCDay() + 6) % 7));
export const kday = (d, opt) => new Intl.DateTimeFormat('ko-KR', {timeZone: 'UTC', month: 'long', day: 'numeric', ...opt}).format(new Date(`${d}T00:00:00Z`));
export const kst = (t) => (t ? new Intl.DateTimeFormat('ko-KR', {
  timeZone: 'Asia/Seoul', month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false,
}).format(new Date(t)) : '');
export const dueText = (due) => {
  const n = days(today(), due);
  return n < 0 ? `${-n}일 지남` : n === 0 ? '오늘까지' : `${n}일 남음`;
};
export const dueState = (due) => {
  const n = days(today(), due);
  return n < 0 ? 'over' : n <= 3 ? 'soon' : 'later';
};
// 벤더와 제품 이름이 겹치면 한 번만 쓴다
export const target = (v, p) => {
  if (!v || !p) return p || v || '';
  return p.toLowerCase().split(/\s+/)[0] === v.toLowerCase().split(/\s+/)[0] ? p : `${v} ${p}`;
};

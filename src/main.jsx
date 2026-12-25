import {StrictMode, useEffect, useState} from 'react';
import {createRoot} from 'react-dom/client';
import './style.css';
import Dashboard from './Dashboard.jsx';
import List from './List.jsx';
import Detail from './Detail.jsx';
import Criteria from './Criteria.jsx';
import {Report, Reports} from './Reports.jsx';

const parse = () => {
  const [path, q = ''] = window.location.hash.replace(/^#\/?/, '').split('?');
  return {path: decodeURIComponent(path), query: new URLSearchParams(q)};
};

function App() {
  const [route, setRoute] = useState(parse);
  const [theme, setTheme] = useState(document.documentElement.dataset.theme);
  const [q, setQ] = useState('');
  useEffect(() => {
    let last = parse().path;
    const on = () => {
      const r = parse();
      setRoute(r);
      if (r.path !== last) window.scrollTo(0, 0);
      last = r.path;
    };
    window.addEventListener('hashchange', on);
    return () => window.removeEventListener('hashchange', on);
  }, []);
  // 기본은 밝은 화면. 방문자가 직접 바꿨을 때만 그 선택을 저장한다
  const toggleTheme = () => {
    const next = theme === 'dark' ? 'light' : 'dark';
    document.documentElement.dataset.theme = next;
    setTheme(next);
    try { localStorage.setItem('pf-mode', next); } catch { /* 저장이 막힌 환경 */ }
  };

  const id = route.path.toUpperCase();
  const isCve = /^CVE-\d{4}-\d{4,}$/.test(id);
  const search = (e) => {
    e.preventDefault();
    const v = q.trim();
    if (!v) return;
    window.location.hash = /^CVE-\d{4}-\d{4,}$/i.test(v) ? `#/${v.toUpperCase()}` : `#/list?q=${encodeURIComponent(v)}`;
    setQ('');
  };
  const nav = (to, label) => (
    <a href={`#/${to}`} aria-current={route.path === to || (to && route.path.startsWith(`${to}/`)) ? 'page' : undefined}>{label}</a>
  );
  return (
    <>
      <a className="skip" href="#main" onClick={(e) => { e.preventDefault(); document.getElementById('main').focus(); }}>본문으로 건너뛰기</a>
      <header className="top">
        <div className="wrap">
          {/* 방패와 SecureNomad는 대문, Patch First는 이 사이트의 첫 화면 */}
          <div className="brand">
            <a className="home" href="https://securenomad.kr/" aria-label="SecureNomad 대문" title="SecureNomad 대문으로 이동"><img src="./img/logo.svg" alt="" width="30" height="30" /><span>SecureNomad</span></a>
            <i aria-hidden="true">/</i>
            <a className="site" href="#/">Patch First</a>
          </div>
          <nav aria-label="주 메뉴">
            {nav('', '대시보드')}{nav('list', '취약점')}{nav('reports', '리포트')}{nav('criteria', '산정 기준')}
          </nav>
          <form onSubmit={search} role="search">
            <input type="search" value={q} onChange={(e) => setQ(e.target.value)}
              placeholder="CVE 번호, 제품, 벤더" aria-label="취약점 검색" />
          </form>
          {/* SecureNomad 사이트 전환: News · Patch First · Wiki · Control 네 사이트 공통 */}
          <nav className="sn-sites" aria-label="SecureNomad 사이트">
            <a href="https://news.securenomad.kr/">News</a>
            <a href="https://patch.securenomad.kr/" aria-current="page">Patch First</a>
            <a href="https://control.securenomad.kr/">Control</a>
            <a href="https://wiki.securenomad.kr/">Wiki</a>
          </nav>
          <button className="theme" type="button" onClick={toggleTheme}
            aria-label={theme === 'dark' ? '밝게 보기' : '어둡게 보기'} title={theme === 'dark' ? '밝게 보기' : '어둡게 보기'}>
            {theme === 'dark'
              ? <svg viewBox="0 0 24 24" width="22" height="22" aria-hidden="true"><path fill="currentColor" d="M9.37 5.51A7.35 7.35 0 0 0 9.1 7.5c0 4.08 3.32 7.4 7.4 7.4.68 0 1.35-.09 1.99-.27A7.01 7.01 0 0 1 12 19c-3.86 0-7-3.14-7-7 0-2.93 1.81-5.45 4.37-6.49zM12 3a9 9 0 1 0 9 9c0-.46-.04-.92-.1-1.36a5.39 5.39 0 0 1-4.4 2.26 5.4 5.4 0 0 1-3.14-9.8c-.44-.06-.9-.1-1.36-.1z"/></svg>
              : <svg viewBox="0 0 24 24" width="22" height="22" aria-hidden="true"><path fill="currentColor" d="M12 9c1.65 0 3 1.35 3 3s-1.35 3-3 3-3-1.35-3-3 1.35-3 3-3m0-2c-2.76 0-5 2.24-5 5s2.24 5 5 5 5-2.24 5-5-2.24-5-5-5zM2 13h2c.55 0 1-.45 1-1s-.45-1-1-1H2c-.55 0-1 .45-1 1s.45 1 1 1zm18 0h2c.55 0 1-.45 1-1s-.45-1-1-1h-2c-.55 0-1 .45-1 1s.45 1 1 1zM11 2v2c0 .55.45 1 1 1s1-.45 1-1V2c0-.55-.45-1-1-1s-1 .45-1 1zm0 18v2c0 .55.45 1 1 1s1-.45 1-1v-2c0-.55-.45-1-1-1s-1 .45-1 1zM5.99 4.58a.996.996 0 0 0-1.41 0 .996.996 0 0 0 0 1.41l1.06 1.06c.39.39 1.03.39 1.41 0s.39-1.03 0-1.41L5.99 4.58zm12.37 12.37a.996.996 0 0 0-1.41 0 .996.996 0 0 0 0 1.41l1.06 1.06c.39.39 1.03.39 1.41 0a.996.996 0 0 0 0-1.41l-1.06-1.06zm1.06-10.96a.996.996 0 0 0 0-1.41.996.996 0 0 0-1.41 0l-1.06 1.06c-.39.39-.39 1.03 0 1.41s1.03.39 1.41 0l1.06-1.06zM7.05 18.36a.996.996 0 0 0 0-1.41.996.996 0 0 0-1.41 0l-1.06 1.06c-.39.39-.39 1.03 0 1.41s1.03.39 1.41 0l1.06-1.06z"/></svg>}
          </button>
        </div>
      </header>
      <main id="main" tabIndex={-1} className="wrap">
        {isCve ? <Detail key={id} id={id} />
          : route.path === 'list' ? <List query={route.query} />
          : route.path === 'criteria' ? <Criteria />
          : route.path === 'reports' ? <Reports />
          : route.path.startsWith('reports/') ? <Report key={route.path} id={route.path.slice(8)} />
          : route.path === '' ? <Dashboard />
          : <div className="empty"><h1>없는 페이지</h1><p><a href="#/">대시보드로 이동</a></p></div>}
      </main>
      <footer className="wrap foot">
        <p>공개 자료를 자동으로 모아 정리한 참고 자료입니다. 실제 조치 전에 벤더 권고와 자산의 노출 여부를 꼭 확인해 주세요.</p>
        <p>This product uses the NVD API but is not endorsed or certified by the NVD.</p>
        <p>© 2026 SecureNomad, <a href="mailto:securenomad@naver.com">securenomad@naver.com</a></p>
      </footer>
    </>
  );
}

createRoot(document.getElementById('root')).render(<StrictMode><App /></StrictMode>);

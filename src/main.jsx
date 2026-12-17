import {StrictMode, useEffect, useState} from 'react';
import {createRoot} from 'react-dom/client';
import './style.css';
import {Ext} from './parts.jsx';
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
          <Ext className="wiki" href="https://wiki.securenomad.kr">SecureNomad 위키</Ext>
          <button className="theme" type="button" onClick={toggleTheme}>
            {theme === 'dark' ? '밝게' : '어둡게'}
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

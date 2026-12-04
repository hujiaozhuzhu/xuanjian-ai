/**
 * XuanJian Web Console — app entry + hash router.
 * Lazy-loads page modules from /static/pages/*.js
 */

(function () {
  const PAGES = {
    dashboard: '/static/pages/dashboard.js',
    scan: '/static/pages/scan.js',
    findings: '/static/pages/findings.js',
    pentest: '/static/pages/pentest.js',
    mobile: '/static/pages/mobile.js',
    reports: '/static/pages/reports.js',
    settings: '/static/pages/settings.js',
  };

  const loaded = {};

  function loadPage(name) {
    const url = PAGES[name];
    if (!url) { renderApp('<div class="error">未知页面: ' + esc(name) + '</div>'); return; }

    if (loaded[name]) {
      renderPage(name);
      return;
    }

    renderApp('<div class="loading">加载 ' + esc(name) + ' 页面...</div>');

    const script = document.createElement('script');
    script.src = url;
    script.onload = function () {
      loaded[name] = true;
      renderPage(name);
    };
    script.onerror = function () {
      renderApp('<div class="error">页面加载失败: ' + esc(url) + '</div>');
    };
    document.head.appendChild(script);
  }

  function renderPage(name) {
    const mod = window.XuanJianPages && window.XuanJianPages[name];
    const app = document.getElementById('app');
    if (!app) return;
    if (mod && typeof mod.render === 'function') {
      try {
        const html = mod.render();
        app.innerHTML = html;
        if (typeof mod.afterRender === 'function') mod.afterRender();
      } catch (e) {
        app.innerHTML = '<div class="error">页面渲染错误: ' + esc(e.message) + '</div>';
      }
    } else {
      app.innerHTML = '<div class="error">页面模块未导出 render(): ' + esc(name) + '</div>';
    }
  }

  function renderApp(html) {
    const app = document.getElementById('app');
    if (app) app.innerHTML = html;
  }

  function esc(s) {
    if (s == null) return '';
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;')
      .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  function router() {
    const hash = location.hash.replace(/^#\/?/, '');
    const parts = hash.split('/');
    const page = parts[0] || 'dashboard';
    loadPage(page);

    // update nav
    document.querySelectorAll('.nav-links a').forEach(function (a) {
      const href = a.getAttribute('href').replace(/^#\/?/, '');
      if (href === page) a.classList.add('active');
      else a.classList.remove('active');
    });
  }

  // expose for pages
  window.XuanJianApp = {
    esc,
    renderPage,
    loadPage,
  };

  // register page namespace
  window.XuanJianPages = window.XuanJianPages || {};

  // init
  window.addEventListener('hashchange', router);
  window.addEventListener('DOMContentLoaded', function () {
    XuanJianWS.connect();
    router();
  });
})();

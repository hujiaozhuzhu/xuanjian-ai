/**
 * Dashboard page — stats cards + recent scans + 9-type event stream.
 */
(function () {
  let events = [];
  const MAX_EVENTS = 30;

  function esc(s) {
    if (s == null) return '';
    return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
  }

  function render() {
    return '\
      <div class="card"><div class="card-title">风险概览</div>\
        <div class="grid-5" id="stat-cards"><div class="loading">加载中...</div></div>\
      </div>\
      <div class="grid-2">\
        <div class="card"><div class="card-title">最近扫描</div>\
          <div id="recent-scans"><div class="loading">加载中...</div></div>\
        </div>\
        <div class="card"><div class="card-title">实时事件流（9 类）</div>\
          <div class="event-stream" id="event-stream"><div class="muted">等待事件...</div></div>\
        </div>\
      </div>';
  }

  function afterRender() {
    loadStats();
    loadScans();
    XuanJianWS.on(onEvent);
  }

  async function loadStats() {
    try {
      const data = await XuanJianAPI.get('/scans');
      let counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
      data.forEach(function (s) {
        counts[s.severity] = (counts[s.severity] || 0) + 1;
      });
      const el = document.getElementById('stat-cards');
      if (!el) return;
      el.innerHTML = '\
        <div class="stat-card stat-critical"><div class="num">' + counts.critical + '</div><div class="label">严重</div></div>\
        <div class="stat-card stat-high"><div class="num">' + counts.high + '</div><div class="label">高危</div></div>\
        <div class="stat-card stat-medium"><div class="num">' + counts.medium + '</div><div class="label">中危</div></div>\
        <div class="stat-card stat-low"><div class="num">' + counts.low + '</div><div class="label">低危</div></div>\
        <div class="stat-card stat-info"><div class="num">' + counts.info + '</div><div class="label">信息</div></div>';
    } catch (e) {
      const el = document.getElementById('stat-cards');
      if (el) el.innerHTML = '<div class="error">' + esc(e.message) + '</div>';
    }
  }

  async function loadScans() {
    try {
      const data = await XuanJianAPI.get('/scans');
      const el = document.getElementById('recent-scans');
      if (!el) return;
      if (!data.length) {
        el.innerHTML = '<div class="muted">暂无扫描记录</div>';
        return;
      }
      el.innerHTML = '<table><tr><th>ID</th><th>状态</th><th>目标</th><th>时间</th></tr>' +
        data.slice(-10).reverse().map(function (s) {
          return '<tr><td>' + esc(s.scan_id) + '</td><td>' + esc(s.status) + '</td><td>' + esc(s.target) + '</td><td>' + esc(s.created_at) + '</td></tr>';
        }).join('') + '</table>';
    } catch (e) {
      const el = document.getElementById('recent-scans');
      if (el) el.innerHTML = '<div class="error">' + esc(e.message) + '</div>';
    }
  }

  function onEvent(event) {
    events.unshift(event);
    if (events.length > MAX_EVENTS) events.pop();
    const el = document.getElementById('event-stream');
    if (!el) return;
    el.innerHTML = events.map(function (e) {
      return '<div class="event-item">' +
        '<span class="event-time">' + esc(e.timestamp) + '</span>' +
        '<span class="event-type">' + esc(e.type) + '</span>' +
        '<span class="event-data">' + esc(JSON.stringify(e.data)) + '</span>' +
        '</div>';
    }).join('');
  }

  window.XuanJianPages = window.XuanJianPages || {};
  window.XuanJianPages.dashboard = { render: render, afterRender: afterRender };
})();

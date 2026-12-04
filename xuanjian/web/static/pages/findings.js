/**
 * Findings page — table with pagination / filter / mark false-positive.
 */
(function () {
  let currentPage = 1;
  let currentSeverity = '';
  let currentScanId = '';

  function esc(s) {
    if (s == null) return '';
    return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
  }

  function render() {
    return '\
      <div class="card"><div class="card-title">发现管理</div>\
        <div class="form-group"><label>扫描 ID</label>\
          <input type="text" id="findings-scan-id" placeholder="留空显示全部" value="' + esc(currentScanId) + '"></div>\
        <div class="grid-2">\
          <div class="form-group"><label>严重度过滤</label>\
            <select id="findings-severity"><option value="">全部</option><option value="critical">严重</option><option value="high">高危</option><option value="medium">中危</option><option value="low">低危</option><option value="info">信息</option></select></div>\
          <div class="form-group"><label>每页</label>\
            <select id="findings-size"><option value="10">10</option><option value="20" selected>20</option><option value="50">50</option></select></div>\
        </div>\
        <button class="btn btn-sm" id="findings-search">查询</button>\
      </div>\
      <div class="card"><div class="card-title">发现列表</div>\
        <div id="findings-table"><div class="loading">点击查询加载...</div></div>\
      </div>';
  }

  function afterRender() {
    const btn = document.getElementById('findings-search');
    if (btn) btn.addEventListener('click', loadFindings);
  }

  async function loadFindings() {
    currentScanId = document.getElementById('findings-scan-id').value.trim();
    currentSeverity = document.getElementById('findings-severity').value;
    const size = parseInt(document.getElementById('findings-size').value) || 20;

    const el = document.getElementById('findings-table');
    if (!el) return;
    el.innerHTML = '<div class="loading">加载中...</div>';

    try {
      let path;
      if (currentScanId) {
        path = '/scans/' + encodeURIComponent(currentScanId) + '/findings?page=' + currentPage + '&size=' + size;
        if (currentSeverity) path += '&severity=' + currentSeverity;
      } else {
        path = '/scans?page=1&size=100';
        const scans = await XuanJianAPI.get('/scans');
        el.innerHTML = '<table><tr><th>扫描ID</th><th>状态</th><th>目标</th><th>引擎</th><th>发现数</th></tr>' +
          scans.map(function (s) {
            return '<tr><td>' + esc(s.scan_id) + '</td><td>' + esc(s.status) + '</td><td>' + esc(s.target) + '</td><td>' + esc(s.engines.join(', ')) + '</td><td>' + s.findings_count + '</td></tr>';
          }).join('') + '</table>';
        return;
      }

      const data = await XuanJianAPI.get(path.replace('/api/v1', ''));
      if (!data.items || !data.items.length) {
        el.innerHTML = '<div class="muted">无发现记录</div>';
        return;
      }
      el.innerHTML = '<table><tr><th>ID</th><th>严重度</th><th>置信度</th><th>标题</th><th>位置</th><th>操作</th></tr>' +
        data.items.map(function (f) {
          return '<tr><td>' + esc(f.id) + '</td>' +
            '<td><span class="badge badge-' + esc(f.severity) + '">' + esc(f.severity) + '</span></td>' +
            '<td><span class="badge badge-' + esc(f.confidence) + '">' + esc(f.confidence) + '</span></td>' +
            '<td>' + esc(f.title) + '</td>' +
            '<td>' + esc(f.file || f.target || '') + '</td>' +
            '<td><button class="btn btn-sm" onclick="XuanJianPages.findings.markFP(\'' + esc(f.id) + '\')">误报</button>' +
            '<button class="btn btn-sm" onclick="XuanJianPages.findings.markConfirmed(\'' + esc(f.id) + '\')">确认</button></td></tr>';
        }).join('') + '</table>';
    } catch (e) {
      el.innerHTML = '<div class="error">' + esc(e.message) + '</div>';
    }
  }

  async function markFP(id) {
    try {
      await XuanJianAPI.patch('/findings/' + encodeURIComponent(id), { status: 'false_positive' });
      alert('已标记为误报');
      loadFindings();
    } catch (e) { alert(e.message); }
  }

  async function markConfirmed(id) {
    try {
      await XuanJianAPI.patch('/findings/' + encodeURIComponent(id), { status: 'confirmed' });
      alert('已确认');
      loadFindings();
    } catch (e) { alert(e.message); }
  }

  window.XuanJianPages = window.XuanJianPages || {};
  window.XuanJianPages.findings = { render: render, afterRender: afterRender, markFP: markFP, markConfirmed: markConfirmed };
})();

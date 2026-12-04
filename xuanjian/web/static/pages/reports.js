/**
 * Reports page — select scan + template + format → generate + download.
 */
(function () {
  function esc(s) {
    if (s == null) return '';
    return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
  }

  function render() {
    return '\
      <div class="card"><div class="card-title">生成报告</div>\
        <div class="form-group"><label>扫描 ID</label>\
          <select id="report-scan-id"><option value="">请选择扫描...</option></select></div>\
        <div class="grid-2">\
          <div class="form-group"><label>模板</label>\
            <select id="report-template"><option value="nsfocus">绿盟 (nsfocus)</option></select></div>\
          <div class="form-group"><label>格式</label>\
            <select id="report-format"><option value="html">HTML</option><option value="md">Markdown</option><option value="docx">DOCX</option></select></div>\
        </div>\
        <button class="btn" id="report-generate-btn">生成报告</button>\
        <div class="mt-16" id="report-result"></div>\
      </div>\
      <div class="card"><div class="card-title">报告说明</div>\
        <ul>\
          <li>报告自动脱敏：客户名→<code>&lt;CLIENT&gt;</code>，密钥→<code>&lt;REDACTED&gt;</code></li>\
          <li>诚实标注：三态（已验证/仿真推演/需人工复核）不提升</li>\
          <li>导出文件落 <code>.xuanjian-runs/reports/</code>（gitignored）</li>\
          <li>DOCX 需 python-docx 依赖</li>\
        </ul>\
      </div>';
  }

  function afterRender() {
    loadScans();
    const btn = document.getElementById('report-generate-btn');
    if (btn) btn.addEventListener('click', onGenerate);
  }

  async function loadScans() {
    try {
      const scans = await XuanJianAPI.get('/scans');
      const sel = document.getElementById('report-scan-id');
      if (!sel) return;
      scans.forEach(function (s) {
        const opt = document.createElement('option');
        opt.value = s.scan_id;
        opt.textContent = s.scan_id + ' (' + s.status + ')';
        sel.appendChild(opt);
      });
    } catch (e) { /* silent */ }
  }

  async function onGenerate() {
    const scanId = document.getElementById('report-scan-id').value;
    const template = document.getElementById('report-template').value;
    const format = document.getElementById('report-format').value;
    const el = document.getElementById('report-result');

    if (!scanId) { alert('请选择扫描'); return; }
    el.innerHTML = '<div class="loading">生成中...</div>';

    try {
      const data = await XuanJianAPI.post('/reports', {
        scan_id: scanId, template: template, format: format
      });
      el.innerHTML = '<div class="card">\
        <div class="flex-between"><span>报告已生成: ' + esc(data.filename) + '</span>\
        <a class="btn btn-sm" href="' + esc(data.download_url) + '" target="_blank">下载</a></div></div>';
    } catch (e) {
      el.innerHTML = '<div class="error">' + esc(e.message) + '</div>';
    }
  }

  window.XuanJianPages = window.XuanJianPages || {};
  window.XuanJianPages.reports = { render: render, afterRender: afterRender };
})();

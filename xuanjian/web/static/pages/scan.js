/**
 * Scan page — launch form + real-time progress + finding stream.
 */
(function () {
  let currentScanId = null;

  function esc(s) {
    if (s == null) return '';
    return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
  }

  function render() {
    return '\
      <div class="card"><div class="card-title">发起扫描</div>\
        <form id="scan-form">\
          <div class="form-group"><label>目标路径/URL</label>\
            <input type="text" id="scan-target" placeholder="如 /workspace/project 或 https://10.0.0.1" required></div>\
          <div class="grid-2">\
            <div class="form-group"><label>目标类型</label>\
              <select id="scan-kind"><option value="source">source</option><option value="url">url</option><option value="host">host</option><option value="apk">apk</option><option value="binary">binary</option></select></div>\
            <div class="form-group"><label>引擎（逗号分隔）</label>\
              <input type="text" id="scan-engines" placeholder="sast,dast,mobile" value="sast"></div>\
          </div>\
          <button type="submit" class="btn">开始扫描</button>\
        </form>\
      </div>\
      <div class="card" id="scan-progress-card" style="display:none;"><div class="card-title">扫描进度</div>\
        <div class="progress-bar"><div class="progress-fill" id="progress-fill" style="width:0%;">0%</div></div>\
        <div class="mt-16" id="finding-stream"></div>\
      </div>';
  }

  function afterRender() {
    const form = document.getElementById('scan-form');
    if (form) form.addEventListener('submit', onSubmit);
    XuanJianWS.on(onEvent);
  }

  async function onSubmit(e) {
    e.preventDefault();
    const target = document.getElementById('scan-target').value.trim();
    const kind = document.getElementById('scan-kind').value;
    const engines = document.getElementById('scan-engines').value
      .split(',').map(function (s) { return s.trim(); }).filter(Boolean);

    if (!target) return;

    try {
      const data = await XuanJianAPI.post('/scans', {
        target: target, target_kind: kind, engines: engines
      });
      currentScanId = data.scan_id;
      XuanJianWS.setPollScanId(currentScanId);
      document.getElementById('scan-progress-card').style.display = '';
      document.getElementById('progress-fill').style.width = '10%';
      document.getElementById('progress-fill').textContent = '10%';
      document.getElementById('finding-stream').innerHTML = '<div class="muted">扫描已启动: ' + esc(currentScanId) + '</div>';
    } catch (e) {
      alert('启动扫描失败: ' + e.message);
    }
  }

  function onEvent(event) {
    if (!currentScanId) return;
    if (event.data && event.data.scan_id !== currentScanId) return;

    if (event.type === 'scan_progress') {
      const phase = event.data.phase || '';
      const msg = event.data.message || '';
      if (phase === 'done' || phase === 'completed') {
        document.getElementById('progress-fill').style.width = '100%';
        document.getElementById('progress-fill').textContent = '100%';
      } else {
        document.getElementById('progress-fill').style.width = '50%';
        document.getElementById('progress-fill').textContent = '50%';
      }
    }

    if (event.type === 'finding_new') {
      const el = document.getElementById('finding-stream');
      if (el) {
        const sev = event.data.severity || 'info';
        el.innerHTML = '<div class="event-item"><span class="badge badge-' + esc(sev) + '">' + esc(sev) + '</span>' +
          '<span>' + esc(event.data.title || '') + '</span></div>' + el.innerHTML;
      }
    }

    if (event.type === 'scan_completed') {
      document.getElementById('progress-fill').style.width = '100%';
      document.getElementById('progress-fill').textContent = '完成';
    }
  }

  window.XuanJianPages = window.XuanJianPages || {};
  window.XuanJianPages.scan = { render: render, afterRender: afterRender };
})();

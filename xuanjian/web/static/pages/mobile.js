/**
 * Mobile page — App upload + unpack progress + manifest audit results.
 */
(function () {
  function esc(s) {
    if (s == null) return '';
    return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
  }

  function render() {
    return '\
      <div class="card"><div class="card-title">移动应用上传</div>\
        <div class="poc-disabled-notice">移动安全审计：上传 APK/IPA 文件进行解包和 manifest 审计。文件路径不进 git。</div>\
        <div class="form-group"><label>选择文件</label>\
          <input type="file" id="mobile-file" accept=".apk,.ipa,.zip"></div>\
        <button class="btn" id="mobile-upload-btn" disabled>上传并解包</button>\
        <div class="mt-16" id="upload-progress"></div>\
      </div>\
      <div class="card" id="manifest-card" style="display:none;">\
        <div class="card-title">Manifest 审计结果</div>\
        <div id="manifest-results"></div>\
      </div>';
  }

  function afterRender() {
    const fileInput = document.getElementById('mobile-file');
    const btn = document.getElementById('mobile-upload-btn');
    if (fileInput) fileInput.addEventListener('change', function () {
      btn.disabled = !fileInput.files.length;
    });
    if (btn) btn.addEventListener('click', onUpload);
    XuanJianWS.on(onEvent);
  }

  async function onUpload() {
    const fileInput = document.getElementById('mobile-file');
    const file = fileInput.files[0];
    if (!file) return;
    const el = document.getElementById('upload-progress');
    el.innerHTML = '<div class="progress-bar"><div class="progress-fill" style="width:30%;">上传中...</div></div>';

    // Note: real upload would use multipart/form-data to a file endpoint.
    // For this SPA demo we simulate the unpack flow via scan API.
    try {
      const data = await XuanJianAPI.post('/scans', {
        target: file.name,
        target_kind: file.name.endsWith('.ipa') ? 'ipa' : 'apk',
        engines: ['mobile'],
      });
      el.innerHTML = '<div class="progress-bar"><div class="progress-fill" style="width:60%;">解包中: ' + esc(data.scan_id) + '</div></div>';
      XuanJianWS.setPollScanId(data.scan_id);
    } catch (e) {
      el.innerHTML = '<div class="error">' + esc(e.message) + '</div>';
    }
  }

  function onEvent(event) {
    if (event.type === 'mobile_unpacked') {
      const el = document.getElementById('upload-progress');
      if (el) {
        el.innerHTML = '<div class="progress-bar"><div class="progress-fill" style="width:100%;">解包完成</div></div>';
      }
      const card = document.getElementById('manifest-card');
      const results = document.getElementById('manifest-results');
      if (card && results) {
        card.style.display = '';
        results.innerHTML = '<table><tr><th>组件</th><th>风险</th><th>说明</th></tr>' +
          '<tr><td>' + esc(event.data.package || 'N/A') + '</td><td><span class="badge badge-high">高危</span></td><td>exported=true 且无权限保护</td></tr>' +
          '<tr><td>debuggable</td><td><span class="badge badge-medium">中危</span></td><td>android:debuggable=true</td></tr>' +
          '</table>';
      }
    }
  }

  window.XuanJianPages = window.XuanJianPages || {};
  window.XuanJianPages.mobile = { render: render, afterRender: afterRender };
})();

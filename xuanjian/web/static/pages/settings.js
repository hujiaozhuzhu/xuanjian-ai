/**
 * Settings page — API key masked / poc toggle / web port.
 */
(function () {
  let config = null;

  function esc(s) {
    if (s == null) return '';
    return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
  }

  function render() {
    return '\
      <div class="card"><div class="card-title">API Key 认证</div>\
        <div id="api-key-info"><div class="loading">加载中...</div></div>\
        <div class="form-group mt-16"><label>设置新 API Key（留空清除）</label>\
          <input type="password" id="api-key-input" placeholder="输入新 Key..."></div>\
        <button class="btn btn-sm" id="save-key-btn">保存到本地</button>\
        <div class="muted mt-16">Key 仅存储在浏览器 localStorage，发送时以 X-XuanJian-Key 头传递。远端访问必须设置 Key。</div>\
      </div>\
      <div class="card"><div class="card-title">功能开关</div>\
        <div id="switches"><div class="loading">加载中...</div></div>\
      </div>\
      <div class="card"><div class="card-title">Web 服务</div>\
        <div id="web-config"><div class="loading">加载中...</div></div>\
      </div>';
  }

  function afterRender() {
    loadConfig();
    const saveBtn = document.getElementById('save-key-btn');
    if (saveBtn) saveBtn.addEventListener('click', saveKey);
  }

  async function loadConfig() {
    try {
      config = await XuanJianAPI.get('/config');

      const keyEl = document.getElementById('api-key-info');
      keyEl.innerHTML = '<div class="config-row"><span>当前 API Key</span><code>' + esc(config.api_key) + '</code></div>';

      const swEl = document.getElementById('switches');
      swEl.innerHTML = '\
        <div class="config-row"><span>PoC 生成（安全红线 #8，默认关）</span>\
          <div class="toggle ' + (config.enable_poc_gen ? 'on' : '') + '" id="toggle-poc" onclick="XuanJianPages.settings.toggle(\'poc\')"></div></div>\
        <div class="config-row"><span>移动应用解包</span>\
          <div class="toggle ' + (config.enable_mobile_unpack ? 'on' : '') + '" id="toggle-mobile" onclick="XuanJianPages.settings.toggle(\'mobile\')"></div></div>';

      const webEl = document.getElementById('web-config');
      webEl.innerHTML = '\
        <div class="config-row"><span>监听地址</span><code>' + esc(config.host) + '</code></div>\
        <div class="config-row"><span>监听端口</span><code>' + esc(config.port) + '</code></div>\
        <div class="config-row"><span>认证模式</span><code>' + esc(config.auth_mode) + '</code></div>\
        <div class="config-row"><span>版本</span><code>' + esc(config.version) + '</code></div>';
    } catch (e) {
      const els = ['api-key-info', 'switches', 'web-config'];
      els.forEach(function (id) {
        const el = document.getElementById(id);
        if (el) el.innerHTML = '<div class="error">' + esc(e.message) + '</div>';
      });
    }
  }

  async function toggle(name) {
    if (!config) return;
    let body;
    if (name === 'poc') {
      body = { enable_poc_gen: !config.enable_poc_gen };
    } else if (name === 'mobile') {
      body = { enable_mobile_unpack: !config.enable_mobile_unpack };
    }
    try {
      await XuanJianAPI.put('/config', body);
      loadConfig();
    } catch (e) {
      alert(e.message);
    }
  }

  function saveKey() {
    const key = document.getElementById('api-key-input').value.trim();
    XuanJianAPI.setKey(key);
    alert(key ? 'Key 已保存到浏览器' : 'Key 已清除');
    loadConfig();
  }

  window.XuanJianPages = window.XuanJianPages || {};
  window.XuanJianPages.settings = { render: render, afterRender: afterRender, toggle: toggle };
})();

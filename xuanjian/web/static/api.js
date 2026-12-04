/**
 * XuanJian Web Console — API client.
 * Wraps fetch, auto-injects X-XuanJian-Key header from localStorage.
 * No external dependencies.
 */

const XuanJianAPI = (function () {
  const KEY_STORAGE = 'xuanjian_api_key';

  function getKey() {
    return localStorage.getItem(KEY_STORAGE) || '';
  }

  function setKey(key) {
    if (key) localStorage.setItem(KEY_STORAGE, key);
    else localStorage.removeItem(KEY_STORAGE);
  }

  async function request(method, path, body) {
    const headers = { 'Content-Type': 'application/json' };
    const key = getKey();
    if (key) headers['X-XuanJian-Key'] = key;

    const opts = { method, headers };
    if (body !== undefined && body !== null) opts.body = JSON.stringify(body);

    try {
      const resp = await fetch('/api/v1' + path, opts);
      if (resp.status === 401) {
        throw new Error('认证失败：请检查 API Key（设置页）');
      }
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data.detail || data.error || '请求失败 ' + resp.status);
      }
      return data;
    } catch (e) {
      if (e.message.startsWith('认证失败') || e.message.includes('fetch')) throw e;
      throw new Error('网络错误: ' + e.message);
    }
  }

  return {
    getKey,
    setKey,
    get: (p) => request('GET', p),
    post: (p, body) => request('POST', p, body),
    put: (p, body) => request('PUT', p, body),
    patch: (p, body) => request('PATCH', p, body),
    delete: (p) => request('DELETE', p),
  };
})();

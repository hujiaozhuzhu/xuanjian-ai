/**
 * XuanJian Web Console — WebSocket client.
 * Connects to /ws/events, auto-reconnects, falls back to polling.
 */

const XuanJianWS = (function () {
  let ws = null;
  let reconnectTimer = null;
  let pollTimer = null;
  let listeners = [];
  let connected = false;
  let pollScanId = null;

  function setStatus(text, online) {
    connected = online;
    const el = document.getElementById('ws-status');
    if (el) {
      el.textContent = 'WS: ' + text;
      el.className = 'ws-status ' + (online ? 'ws-online' : 'ws-offline');
    }
  }

  function emit(event) {
    listeners.forEach(function (fn) {
      try { fn(event); } catch (e) { console.error('ws listener error', e); }
    });
  }

  function connect() {
    if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) return;
    try {
      const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
      ws = new WebSocket(proto + '//' + location.host + '/ws/events');

      ws.onopen = function () {
        setStatus('已连接', true);
        stopPolling();
      };

      ws.onmessage = function (msg) {
        try {
          const event = JSON.parse(msg.data);
          emit(event);
        } catch (e) { /* ignore parse errors (ping) */ }
      };

      ws.onerror = function () {
        setStatus('错误', false);
      };

      ws.onclose = function () {
        setStatus('断开', false);
        ws = null;
        scheduleReconnect();
        startPolling();
      };
    } catch (e) {
      setStatus('不可用', false);
      scheduleReconnect();
      startPolling();
    }
  }

  function scheduleReconnect() {
    if (reconnectTimer) return;
    reconnectTimer = setTimeout(function () {
      reconnectTimer = null;
      connect();
    }, 3000);
  }

  function startPolling() {
    if (pollTimer) return;
    pollTimer = setInterval(function () {
      if (!pollScanId) return;
      XuanJianAPI.get('/scans/' + pollScanId + '/events').then(function (data) {
        if (data.events) data.events.forEach(emit);
      }).catch(function () { /* silent */ });
    }, 3000);
  }

  function stopPolling() {
    if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
  }

  function setPollScanId(scanId) {
    pollScanId = scanId;
  }

  function on(fn) {
    listeners.push(fn);
  }

  function off(fn) {
    listeners = listeners.filter(function (f) { return f !== fn; });
  }

  return { connect, on, off, setPollScanId, isConnected: () => connected };
})();

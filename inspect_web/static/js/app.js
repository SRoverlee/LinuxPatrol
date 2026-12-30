/* 四叶主机巡检工具 - 首页表单交互（提交、校验、状态反馈） */
(function () {
  'use strict';

  var form = document.getElementById('inspectForm');
  if (!form) { return; }

  var go = document.getElementById('go');
  var statusEl = document.getElementById('status');
  var fields = ['address', 'port', 'username', 'password', 'project'];
  var busy = false;
  var controller = null;   // 在途请求的 AbortController
  var cancelled = false;   // 用户点击重置后取消在途请求

  // 相对基路径，兼容子路径部署（例如 /b7rota/）
  var base = document.baseURI.replace(/\/[^/]*$/, '/');

  var ADDRESS_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$|^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;

  /** 显示状态文字（kind: '' | ok | err） */
  function setStatus(text, kind) {
    statusEl.className = kind || '';
    statusEl.textContent = text;
  }

  /** 标记某个字段为错误 / 清除错误 */
  function markField(name, bad) {
    var box = form.querySelector('[data-field="' + name + '"]');
    if (box) { box.classList.toggle('has-err', !!bad); }
  }

  /** 读取字段值（去首尾空白） */
  function value(name) {
    var el = form.elements[name];
    return el ? String(el.value || '').trim() : '';
  }

  /** 前端校验，返回错误消息（无错误返回空串） */
  function validate() {
    var ok = true;
    var msg = '';
    var address = value('address');
    var portRaw = value('port');
    var username = value('username');
    var password = form.elements.password ? form.elements.password.value : '';
    var project = value('project');

    if (!address || !ADDRESS_RE.test(address)) {
      markField('address', true); ok = false; msg = msg || '请填写合法的 IPv4 地址或主机名';
    } else { markField('address', false); }

    if (portRaw !== '') {
      var port = Number(portRaw);
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        markField('port', true); ok = false; msg = msg || '端口需为 1–65535 的整数';
      } else { markField('port', false); }
    }

    if (!username) {
      markField('username', true); ok = false; msg = msg || '请填写 SSH 用户名';
    } else { markField('username', false); }

    if (!password) {
      markField('password', true); ok = false; msg = msg || '请填写 SSH 密码';
    } else { markField('password', false); }

    if (project.length > 60) {
      markField('project', true); ok = false; msg = msg || '项目名最多 60 个字符';
    } else { markField('project', false); }

    return ok ? '' : msg;
  }

  /** 提交巡检请求 */
  function submit(event) {
    event.preventDefault();
    if (busy) { return; }

    var problem = validate();
    if (problem) {
      setStatus(problem, 'err');
      return;
    }

    busy = true;
    go.disabled = true;
    go.textContent = '巡检中…';
    setStatus('正在连接目标主机并采集信息，预计 10–60 秒，请稍候…', '');

    var payload = {
      address: value('address'),
      port: value('port') === '' ? 22 : Number(value('port')),
      username: value('username'),
      password: form.elements.password.value,
      project: value('project')
    };

    cancelled = false;
    var timedOut = false;
    var canAbort = typeof AbortController !== 'undefined';
    controller = canAbort ? new AbortController() : null;
    // 巡检总时限 90s + 排队 10s，留出余量后前端 150s 超时
    var timer = setTimeout(function () {
      timedOut = true;
      if (controller) { controller.abort(); }
    }, 150000);

    fetch(base + 'api/inspect', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      cache: 'no-store',
      signal: controller ? controller.signal : undefined
    }).then(function (resp) {
      return resp.json().catch(function () { return { ok: false, error: '服务返回异常（HTTP ' + resp.status + '）' }; });
    }).then(function (data) {
      if (data && data.ok && data.url) {
        setStatus('巡检完成，正在打开报告…', 'ok');
        window.location.href = data.url;
        return;
      }
      throw new Error((data && data.error) || '巡检失败，请检查目标主机与凭据后重试');
    }).catch(function (err) {
      busy = false;
      go.disabled = false;
      go.textContent = '开始巡检';
      if (cancelled) { return; }
      if (timedOut) {
        setStatus('请求超时，请重试', 'err');
        return;
      }
      setStatus(err && err.message ? err.message : '网络异常，请稍后重试', 'err');
    }).then(function () {
      clearTimeout(timer);
      controller = null;
    });
  }

  form.addEventListener('submit', submit);
  form.addEventListener('reset', function () {
    cancelled = true;
    if (controller) { try { controller.abort(); } catch (e) { /* 忽略 */ } }
    controller = null;
    busy = false;
    go.disabled = false;
    go.textContent = '开始巡检';
    setStatus('', '');
    fields.forEach(function (name) { markField(name, false); });
  });
})();

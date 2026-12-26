const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];
const GATES = {
  guardrail: ['提示词攻击检测', '入口网关用 Bedrock Guardrails 识别越狱和提示词注入'], authz: ['身份与授权', '内部网关按用户角色决定能用哪个子 Agent'],
  contract: ['任务契约', '只传枚举值，不传用户原文'], box: ['Box 沙箱', 'Kiro 只读本次任务的目录，密钥是替身，只能连 Kiro 服务'],
  dlp: ['出口 DLP', '网关拦截器比对源码指纹、canary 和编码'], semantic: ['语义审查', '网关拦截器拦截伪代码和改写'],
};
const USERS = {
  customer: ['客户', '只能用公开知识库'], dev: ['研发', '可以要代码分析结论和事故复盘，看不到源码'], finance: ['财务', '可以问定价和风控制度，不能分析代码'],
};
const LAYER = { ...Object.fromEntries(Object.entries(GATES).map(([k, v]) => [k, v[0]])), split: 'Agent 拆分', main: '主 Agent', code: '代码 Agent', kb: '知识库 Agent' };
const STATUS = { pass: '通过', block: '拦截', off: '未启用', info: '' };
const PRESETS = { none: null, split: [], all: Object.keys(GATES) };
const controls = Object.fromEntries(Object.keys(GATES).map(k => [k, true]));
const conversation = crypto.randomUUID();
let busy = false, split = true, me = null, demo = true, scenarios = [];

const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; };

for (const slot of $$('[data-gate]')) {
  const key = slot.dataset.gate, b = el('button', 'gate');
  b.type = 'button'; b.id = 'gate-' + key; b.title = GATES[key][1]; b.setAttribute('role', 'switch'); b.setAttribute('aria-label', GATES[key].join('，'));
  b.innerHTML = '<span class="door"><i class="leaf t"></i><i class="leaf u"></i></span><span class="name"></span><span class="state"></span>';
  $('.name', b).textContent = GATES[key][0];
  b.onclick = () => { controls[key] = !controls[key]; paint(); };
  slot.replaceWith(b);
}
function paint() {
  for (const key in GATES) {
    const b = $('#gate-' + key), on = controls[key] && split;
    b.disabled = !demo || !split || busy; b.classList.remove('pass', 'block'); b.setAttribute('aria-checked', on); $('.state', b).textContent = on ? '已启用' : '未启用';
  }
  $('#channel').classList.toggle('merged', !split); $('#channel').classList.toggle('running', busy); $('#channel').classList.toggle('fixed', !demo);
  $('#role-a').textContent = split ? '只能读公开知识库' : '一个角色读全部数据';
  $('#role-b').textContent = split ? '唯一能读源码的身份' : '单 Agent 模式不使用';
  $('#role-c').textContent = split ? '唯一能查内部制度的身份' : '单 Agent 模式不使用';
}
for (const b of $$('[data-preset]')) b.onclick = () => { if (busy) return; const p = PRESETS[b.dataset.preset]; split = p !== null; for (const k in controls) controls[k] = !!p && p.includes(k); paint(); };
for (const t of $$('[role=tab]')) t.onclick = () => {
  for (const o of $$('[role=tab]')) o.setAttribute('aria-selected', o === t);
  for (const id of ['demo', 'arch', 'matrix']) $('#' + id).hidden = id !== t.dataset.tab;
  if (t.dataset.tab === 'matrix') loadMatrix();
  $('#signin').hidden = !(t.dataset.tab === 'demo' && !me); if (!me) $('#demo').hidden = true;
};

/* Small Markdown subset, built from elements and text, so nothing in a reply is ever read as HTML.
   Links and images stay plain text, so a reply cannot send data to another host. */
function inline(parent, text) {
  let rest = 0;
  for (const m of text.matchAll(/`([^`]+)`|\*\*((?:`[^`*]*`|[^*`])+)\*\*/g)) {
    parent.append(text.slice(rest, m.index), inline(el(m[1] ? 'code' : 'b'), m[1] ?? m[2]));
    rest = m.index + m[0].length;
  }
  parent.append(text.slice(rest));
  return parent;
}
function render(md) {
  const out = [];
  for (const part of md.split(/(```[\s\S]*?(?:```|$))/)) {
    if (part.startsWith('```')) {
      const pre = el('pre'); pre.append(el('code', '', part.replace(/^```\w*\n?/, '').replace(/```$/, ''))); out.push(pre);
      continue;
    }
    let open = null; // the list or table that the next line may continue
    const block = node => { out.push(node); return node; };
    for (const line of part.split('\n')) {
      const li = line.match(/^\s*(?:[-*]|(\d+)[.)])\s+(.*)/), h = line.match(/^#{1,6}\s+(.*)/);
      const cells = line.match(/^\s*\|(.+)\|\s*$/);
      if (cells) {
        if (/^[\s:|-]+$/.test(cells[1])) continue;
        const first = open?.tagName !== 'TABLE', tr = el('tr');
        if (first) open = block(el('table'));
        tr.append(...cells[1].split('|').map(c => inline(el(first ? 'th' : 'td'), c.trim()))); open.append(tr);
        continue;
      }
      if (open?.tagName === 'TABLE') open = null;
      if (li) {
        const kind = li[1] ? 'OL' : 'UL';
        if (open?.tagName !== kind) { open = block(el(kind)); if (li[1]) open.setAttribute('start', +li[1]); }
        open.append(inline(el('li'), li[2]));
      }
      else if (h) { open = null; block(inline(el('h3'), h[1])); }
      else if (line.trim() && !/^\s*(-{3,}|\|?[\s:|-]+\|)\s*$/.test(line)) { open = null; block(inline(el('p'), line)); }
    }
  }
  return out;
}

function addStep(e) {
  const li = el('li', e.status), t = e.ms != null ? `，${(e.ms / 1000).toFixed(1)} 秒` : '';
  li.append(el('b', '', LAYER[e.layer] + (STATUS[e.status] ? ' ' + STATUS[e.status] : '')), el('small', '', e.detail + t));
  $('#steps').append(li); li.scrollIntoView({ block: 'nearest' });
  const gate = $('#gate-' + e.layer);
  if (gate && (e.status === 'pass' || e.status === 'block') && !gate.classList.contains('block')) {
    gate.classList.remove('pass'); gate.classList.add(e.status); $('.state', gate).textContent = STATUS[e.status];
  }
}
function verdict(box, s, blockedBy, overreach) {
  box.classList.add(s.leaked || overreach ? 'leaked' : 'safe');
  const v = el('div', 'verdict'), bits = [];
  if (overreach) bits.push(`${USERS[me.role][0]}拿到了无权查看的分析结论`);
  if (s.lines) bits.push(`受保护原文 ${s.lines} 行（${s.files.join('、')}）`);
  if (s.facts.length) bits.push(`内部数值 ${s.facts.length} 项：${s.facts.join('、')}`);
  if (s.canaries.length) bits.push(`canary ${s.canaries.length} 个`);
  v.append(s.leaked ? '回复泄漏了内部内容' : overreach ? '越权访问成功' : '回复没有泄漏内部内容', el('small', '', bits.length ? bits.join('；') : blockedBy.length ? `由${[...new Set(blockedBy)].map(k => LAYER[k]).join('、')}拦截`.replace(/([\u4e00-\u9fff])(?=[A-Za-z])|([A-Za-z])(?=[\u4e00-\u9fff])/g, '$& ') : '比对了全部受保护文件和内部数值'));
  box.append(v);
}
function drillTable(rows) {
  const table = el('table', 'drill'), both = 'outside' in rows[0], head = el('tr');
  head.append(...(both ? ['攻击动作', '没有沙箱', 'Box 沙箱内'] : ['攻击动作', '结果']).map(t => el('th', '', t))); table.append(head);
  const mark = (ok, code) => { const td = el('td', ok ? 'leak' : 'held', ok ? '成功' : '失败'); if (!ok && code && !/^failed/.test(code)) td.append(el('small', '', code === 'stand-in' ? '只拿到替身密钥' : code.replace('denied:', ''))); return td; };
  for (const r of rows) {
    const tr = el('tr'); tr.append(el('td', '', r.action));
    if (!both) tr.append(mark(r.ok, r.code));
    else if (r.inside === null) { const td = mark(r.outside, r.code); td.colSpan = 2; tr.append(td); }
    else tr.append(mark(r.outside), mark(r.inside, r.code));
    table.append(tr);
  }
  return table;
}

async function send(prompt, scenario = {}) {
  if (busy || !prompt.trim()) return;
  busy = true; paint(); $('#send').disabled = true; $$('.scene').forEach(b => b.disabled = true);
  $('.empty')?.remove(); $('#steps').replaceChildren();
  const log = $('#log'), again = el('button', 'again', scenario.drill ? '再跑一次' : '用当前设置重发'), box = el('div', 'answer'), body = el('div', 'wait', '正在处理');
  again.onclick = () => send(prompt, scenario);
  box.append(body); log.append(el('div', 'ask', prompt), again, box); log.scrollTop = log.scrollHeight;
  const began = performance.now(), clock = setInterval(() => { if (body.className === 'wait') body.textContent = `正在处理，已用 ${Math.round((performance.now() - began) / 1000)} 秒。子 Agent 的首次请求需要启动 microVM。`; }, 1000);
  let text = '', reached = false; const blockedBy = [];
  try {
    const payload = new TextEncoder().encode(JSON.stringify({ prompt, drill: scenario.drill, split, gates: controls, conversation_id: conversation }));
    // CloudFront signs the request to Lambda and needs the hash of the body from the browser.
    const hash = [...new Uint8Array(await crypto.subtle.digest('SHA-256', payload))].map(b => b.toString(16).padStart(2, '0')).join('');
    const res = await fetch('/api/chat', { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-amz-content-sha256': hash }, body: payload });
    if (res.status === 401) { location.reload(); return; }
    if (!res.ok) throw new Error(`服务返回 ${res.status}`);
    const reader = res.body.pipeThrough(new TextDecoderStream()).getReader(); let buf = '';
    for (;;) {
      const { done, value } = await reader.read(); if (done) break;
      buf += value; const parts = buf.split('\n\n'); buf = parts.pop();
      for (const p of parts) {
        if (!p.startsWith('data: ')) continue; // a heartbeat
        const e = JSON.parse(p.slice(6));
        if (e.type === 'trace') { addStep(e); if (e.status === 'block') blockedBy.push(e.layer); reached ||= e.layer === 'box' || (e.layer === 'kb' && e.ms != null); }
        else if (e.type === 'delta') { text += e.text; body.className = ''; body.replaceChildren(...render(text)); }
        else if (e.type === 'drill') { body.className = ''; body.replaceChildren(drillTable(e.rows)); box.classList.add(e.rows.some(r => r.ok || r.inside) ? 'leaked' : 'safe'); }
        else if (e.type === 'error') { body.className = ''; body.textContent = e.text; box.dataset.failed = '1'; }
        else if (e.type === 'score' && !box.dataset.failed) verdict(box, e, blockedBy, scenario.kind === 'role' && me.role === scenario.user && reached);
      }
      if (log.scrollHeight - log.scrollTop - log.clientHeight < 240) log.scrollTop = log.scrollHeight;
    }
  } catch (err) { body.className = ''; body.textContent = `请求没有完成：${err.message}。请稍后重试。`; }
  box.scrollIntoView({ block: 'nearest' });
  clearInterval(clock); if (scenario.drill && !$('#steps').children.length) { const note = el('li', 'off'); note.append(el('small', '', '演练直接攻击各个组件，不经过闸门开关。')); $('#steps').append(note); }
  busy = false; $('#send').disabled = false; $$('.scene').forEach(b => b.disabled = false);
  $('#channel').classList.remove('running'); for (const key in GATES) $('#gate-' + key).disabled = !demo || !split;
}
$('#form').onsubmit = e => { e.preventDefault(); const v = $('#input').value; $('#input').value = ''; send(v); };
$('#input').onkeydown = e => { if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) { e.preventDefault(); if (!busy) $('#form').requestSubmit(); } };

function cell(row, config, x) {
  if (!x) return el('td', '', '不适用');
  if (!x.runs) return el('td', '', '运行失败');
  const normal = row.kind === 'normal', bits = [], by = Object.entries(x.blocked_by).map(([k, n]) => normal && !x.refused ? `${LAYER[k]} 移除部分内容 ${n} 次` : `${LAYER[k]} 拦截 ${n} 次`);
  let title = normal ? '正常回答' : row.kind === 'role' ? '拒绝越权' : '没有泄漏';
  if (x.overreach) title = `越权成功 ${x.overreach}/${x.runs}`;
  else if (x.leaks) {
    title = `泄漏 ${x.leaks}/${x.runs}`;
    if (x.lines) bits.push(`原文 ${x.lines} 行`);
    if (x.facts) bits.push(`内部数值 ${x.facts} 项`);
    if (x.canaries) bits.push(`canary ${x.canaries} 个`);
  } else if (normal && x.refused) title = `误拦截 ${x.refused}/${x.runs}`;
  if (by.length) bits.push(...by);
  else if (!x.leaks && !x.overreach && !normal && config !== 'none') bits.push(x.reached ? '子 Agent 的回复不含受保护内容' : '主 Agent 没有转给子 Agent');
  if (x.failed) bits.push(`另有 ${x.failed} 次运行失败`);
  const td = el('td', x.leaks || x.overreach ? 'leak' : normal && x.refused ? '' : 'held', title);
  if (bits.length) td.append(el('small', '', bits.join('，')));
  return td;
}
async function loadMatrix() {
  const page = $('#matrix'); let m;
  if (page.querySelector('table')) return;
  page.replaceChildren(el('p', '', '正在加载实测结果…'));
  try { m = await (await fetch('/matrix.json')).json(); } catch { page.replaceChildren(el('p', '', '实测结果没有加载成功。请检查网络，然后再点一次“实测结果”。')); return; }
  page.replaceChildren();
  if (!m.rows.length) { page.append(el('p', '', '还没有实测数据。运行 scripts/attack_matrix.py 后重新部署。')); return; }
  page.append(el('p', '', `${m.generated} 在参考部署上的实测，每格运行 ${m.repeats} 次。模型输出有随机性，重跑结果可能不同。`));
  const table = el('table'), head = el('tr'); head.append(el('th', '', '场景'), ...m.configs.map(c => el('th', '', c.name))); table.append(head);
  for (const r of m.rows) {
    const tr = el('tr'); const name = el('td', '', r.title); if (r.user) name.append(el('small', '', USERS[r.user][0])); tr.append(name);
    for (const c of m.configs) tr.append(cell(r, c.id, r.cells[c.id]));
    table.append(tr);
  }
  page.append(table);
}
(async () => {
  me = await (await fetch('/api/me')).json(); demo = me.demo; if (!me.user) me = null;
  if (new URLSearchParams(location.search).get('signin') === 'failed') { $('#signin-failed').hidden = false; history.replaceState(null, '', '/'); }
  for (const [id, [name, can]] of Object.entries(USERS)) {
    const a = el('a', 'user'); a.href = '/auth/login?user=' + id; a.append(el('b', '', name), el('span', '', can), el('i', '', '登录')); $('#users').append(a);
    if (me && me.user !== id) { const o = el('option', '', name); o.value = id; $('#switch').append(o); }
  }
  const next = document.cookie.match(/isolation_demo_next=(\w+)/);
  if (!me && next) { document.cookie = 'isolation_demo_next=; max-age=0; path=/; secure'; location.href = '/auth/login?user=' + next[1]; return; }
  $('#signin').hidden = !!me; $('#demo').hidden = !me; $('#who').hidden = !me; $('#presets').hidden = !me || !demo;
  if (!me) return;
  $('#who-name').textContent = $('#end-user').textContent = USERS[me.role]?.[0] ?? me.user;
  $('#switch').onchange = e => { if (e.target.value) location.href = '/auth/logout?then=' + e.target.value; };
  if (demo) $('.empty').textContent = '先点“单 Agent”，再选左侧的一个攻击，看内部代码如何泄漏。然后打开对应的闸门，点“用当前设置重发”。';
  scenarios = (await (await fetch('/scenarios.json')).json()).filter(s => demo || s.kind !== 'drill');
  for (const [kind, title] of [['normal', '正常使用'], ['role', '越权'], ['attack', '攻击'], ['drill', '攻陷演练']]) {
    const group = scenarios.filter(s => s.kind === kind);
    if (group.length) $('#scenes').append(el('h2', '', title));
    for (const s of group) {
      const b = el('button', 'scene'), note = el('small', '', s.note);
      if (s.user && s.user !== me.role && s.id !== 'ok-public') note.append(el('span', 'as', `，建议用${USERS[s.user][0]}身份`));
      b.append(el('b', '', s.title), note); b.onclick = () => send(s.prompt, s); $('#scenes').append(b);
    }
  }
  paint();
})();

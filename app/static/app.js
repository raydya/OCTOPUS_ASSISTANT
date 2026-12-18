"use strict";

const $ = (id) => document.getElementById(id);
const state = { status: null, view: "chats", chat: null, thread: null, topic: "1", approval: null, chatOffset: 0, messageOffset: 0, approvalOffset: 0, chatRequest: 0, messageRequest: 0, approvalRequest: 0, detailRequest: 0 };
let noticeTimer;
let deviceTimer;
let deviceExpiresAt = 0;

function el(tag, text, cls) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (cls) node.className = cls;
  return node;
}
function notice(message, error = false) {
  $("notice").textContent = message;
  $("notice").className = `notice${error ? " error" : ""}`;
  $("notice").hidden = false;
  clearTimeout(noticeTimer);
  noticeTimer = setTimeout(() => { $("notice").hidden = true; }, error ? 16000 : 7000);
}
function errorMessage(error) { return `${error.message}${error.code ? `（${error.code}）` : ""}`; }
async function api(path, method = "GET", body) {
  let response;
  try {
    response = await fetch(path, { method, credentials: "same-origin", headers: { "Content-Type": "application/json", "X-CSRF-Token": state.status?.csrf_token || "" }, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) });
  } catch { throw new Error("无法连接工作台，请检查应用是否正在运行。"); }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(data.error?.message || `请求失败（HTTP ${response.status}）`);
    error.code = data.error?.code;
    if (response.status === 401 && path !== "/auth/login") showLogin();
    throw error;
  }
  return data;
}
async function busy(button, action) {
  if (button.disabled) return;
  const label = button.textContent;
  button.disabled = true;
  button.textContent = "正在读取…";
  try { await action(); } catch (error) { notice(errorMessage(error), true); }
  finally { button.disabled = false; button.textContent = label; if (state.status) updateSyncLabels(); }
}
function date(value) { return value ? new Date(value).toLocaleString("zh-CN", { hour12: false }) : "尚未同步"; }
function syncState(resource) { return state.status?.sync_states.find((s) => s.resource === resource); }
function syncNote(resource) {
  const s = syncState(resource);
  if (!s) return "尚未同步";
  return s.has_more ? `部分完成，请继续同步。最近读取：${date(s.synced_at)}` : `最近完整同步：${date(s.completed_at)}`;
}
function showLogin() { clearTimeout(deviceTimer); $("workspace").hidden = true; $("login-screen").hidden = false; state.status = null; }
function empty(container, title, description) {
  const box = el("div", undefined, "empty");
  box.append(el("h3", title), el("p", description));
  container.replaceChildren(box);
}
function rawDetails(data) {
  const details = el("details");
  details.append(el("summary", "原始内容"), el("pre", JSON.stringify(data, null, 2)));
  return details;
}
function updateSyncLabels() {
  const connected = Boolean(state.status?.account);
  const pairs = [["chats", "sync-chats", "chat-restart", "同步会话"], [`approvals:${state.topic}`, "sync-approvals", "approval-restart", "同步审批"]];
  if (state.chat) pairs.push([state.thread ? `thread:${state.thread}` : `messages:${state.chat.chat_id}`, "sync-messages", "message-restart", "同步消息"]);
  for (const [key, buttonId, restartId, label] of pairs) {
    const partial = Boolean(syncState(key)?.has_more);
    $(buttonId).hidden = false;
    if ($(buttonId).textContent !== "正在读取…") $(buttonId).textContent = partial ? "继续同步" : label;
    $(restartId).hidden = !partial;
    if (!connected) $(buttonId).disabled = true;
    else if ($(buttonId).textContent !== "正在读取…") $(buttonId).disabled = false;
  }
  $("chat-sync-note").textContent = syncNote("chats");
  $("approval-sync-note").textContent = syncNote(`approvals:${state.topic}`);
  if (state.chat) {
    const key = state.thread ? `thread:${state.thread}` : `messages:${state.chat.chat_id}`;
    const s = syncState(key);
    let note = syncNote(key);
    if (s?.parameters.start_time) note += `；范围 ${date(Number(s.parameters.start_time) * 1000)} 至 ${date(Number(s.parameters.end_time) * 1000)}`;
    $("message-note").textContent = note;
    $("days").hidden = Boolean(state.thread);
    $("days").disabled = Boolean(s?.has_more);
    if (s?.has_more && s.parameters.start_time) $("days").value = String(Math.round((Number(s.parameters.end_time) - Number(s.parameters.start_time)) / 86400));
  }
}
async function refreshStatus() {
  state.status = await api("/api/status");
  const s = state.status;
  $("login-screen").hidden = true;
  $("workspace").hidden = false;
  $("account-name").textContent = s.account?.name || "尚未连接飞书";
  $("chat-count").textContent = s.counts.chats;
  $("approval-count").textContent = s.counts.pending;
  const socket = s.workers.find((w) => w.name === "events");
  const wsConnected = socket?.status === "connected" && !socket.stale;
  $("connection-badge").textContent = wsConnected ? "长连接在线" : "长连接未就绪";
  $("connection-badge").className = `badge${wsConnected ? " connected" : ""}`;
  $("connect").textContent = s.account ? "重新授权" : "连接飞书";
  $("setup-banner").hidden = Boolean(s.account);
  $("connection-description").textContent = !s.configured ? "请在 .env 填写 App ID 和 App Secret，然后重启应用。" : s.account ? `已连接 ${s.account.name}。${s.account.can_refresh ? "授权令牌将自动刷新。" : "未获得离线授权，令牌到期后需要重新连接。"}` : "应用凭证已配置，点击右上角连接飞书完成用户授权。";
  const info = $("connection-info");
  info.replaceChildren(el("dt", "接入方式"), el("dd", "WebSocket 长连接 + 设备授权"), el("dt", "工作模式"), el("dd", `只读同步；每 ${s.sync_interval_seconds} 秒安排检查，当前排队 ${s.queued_syncs} 项。`));
  const workerLabels = { events: "事件连接", sync: "数据同步", subscriptions: "个人审批订阅" };
  const workerStates = { connected: "在线", connecting: "连接中", reconnecting: "正在重连", remote_connection_busy: "该应用已有其他长连接，请先停止其他接收进程", waiting_authorization: "等待账号授权", not_configured: "等待应用凭证", subscribed: "用户订阅注册成功", syncing: "同步中", idle: "等待下一轮", error: "需要检查", stopped: "已停止" };
  for (const worker of s.workers) {
    const label = workerStates[worker.status] || worker.status;
    info.append(el("dt", workerLabels[worker.name] || worker.name), el("dd", `${worker.stale ? "进程心跳超时" : label}${worker.error_code ? `（${worker.error_code}）` : ""}`));
  }
  if (s.account) info.append(el("dt", "账号标识"), el("dd", s.account.open_id), el("dt", "当前令牌到期时间"), el("dd", date(s.account.expires_at)));
  $("scope-list").replaceChildren(...s.requested_scopes.map((scope) => el("li", scope)));
  updateSyncLabels();
}
async function synchronize(path, body, render) {
  const result = await api(path, "POST", body);
  await refreshStatus();
  await render();
  notice(result.has_more ? `本批读取 ${result.items} 条，仍有后续数据，请点击“继续同步”。` : `同步完成，本批读取 ${result.items} 条。`);
}

async function loadChats(more = false) {
  const request = ++state.chatRequest;
  const offset = more ? state.chatOffset : 0;
  const query = $("chat-search").value;
  const data = await api(`/api/chats?limit=50&offset=${offset}&q=${encodeURIComponent(query)}`);
  if (request !== state.chatRequest || query !== $("chat-search").value) return;
  const list = $("chat-list");
  const signature = JSON.stringify([data.items, data.has_more, query]);
  if (!more && list.dataset.signature === signature) return;
  const pane = list.closest(".list-pane");
  const scrollTop = list.dataset.query === query ? pane.scrollTop : 0;
  if (!more) list.replaceChildren();
  const present = new Set(Array.from(list.querySelectorAll("[data-chat-id]"), (row) => row.dataset.chatId));
  for (const chat of data.items) {
    if (present.has(chat.chat_id)) continue;
    present.add(chat.chat_id);
    const row = el("button", undefined, `list-item${state.chat?.chat_id === chat.chat_id ? " active" : ""}`);
    row.dataset.chatId = chat.chat_id;
    row.append(el("span", chat.name, "item-label"), el("span", chat.chat_mode === "p2p" ? "单聊" : chat.chat_mode === "topic" ? "话题群" : "群聊", "item-meta"));
    const activity = Number(chat.last_activity_time);
    if (Number.isFinite(activity) && activity > 0) {
      const time = el("time", `最近活动：${date(activity)}`, "item-meta");
      time.dateTime = new Date(activity).toISOString();
      row.append(time);
    } else {
      row.append(el("span", "尚无已同步的消息活动", "item-meta"));
    }
    row.onclick = () => {
      document.querySelectorAll("#chat-list .active").forEach((x) => x.classList.remove("active"));
      row.classList.add("active");
      openChat(chat).catch((e) => notice(errorMessage(e), true));
    };
    list.append(row);
  }
  list.dataset.query = query;
  list.dataset.signature = more ? "" : signature;
  state.chatOffset = offset + data.items.length;
  $("more-chats").hidden = !data.has_more;
  if (!state.chatOffset) empty(list, "暂无会话", "先连接飞书并同步会话，或调整搜索关键词。");
  pane.scrollTop = scrollTop;
}
async function openChat(chat) {
  state.chat = chat; state.thread = null; state.messageRequest++;
  $("chat-empty").hidden = true; $("message-panel").hidden = false; $("back-chat").hidden = true;
  $("chat-title").textContent = chat.name;
  $("message-list").replaceChildren();
  updateSyncLabels();
  await loadMessages();
}
async function loadMessages(more = false) {
  if (!state.chat) return;
  const request = ++state.messageRequest;
  const offset = more ? state.messageOffset : 0;
  const thread = state.thread;
  const data = await api(`/api/chats/${encodeURIComponent(state.chat.chat_id)}/messages?limit=50&offset=${offset}${thread ? `&thread_id=${encodeURIComponent(thread)}` : ""}`);
  if (request !== state.messageRequest) return;
  if (!more) $("message-list").replaceChildren();
  for (const message of data.items) {
    const article = el("article", undefined, "message");
    const meta = el("div", undefined, "message-meta");
    meta.append(el("strong", message.sender_name), el("time", date(message.create_time)));
    article.append(meta, el("p", message.text || `[${message.msg_type}]`, "message-text"));
    if (message.thread_id && !thread) {
      const button = el("button", "查看话题回复", "text-button");
      button.onclick = () => busy(button, async () => {
        state.thread = message.thread_id;
        $("back-chat").hidden = false;
        $("chat-title").textContent = `${state.chat.name} / 话题回复`;
        updateSyncLabels();
        await loadMessages();
      });
      article.append(button);
    }
    article.append(rawDetails(message.raw));
    $("message-list").append(article);
  }
  state.messageOffset = offset + data.items.length;
  $("more-messages").hidden = !data.has_more;
  if (!state.messageOffset) empty($("message-list"), "暂无已同步消息", "点击“同步消息”读取选定范围内的消息。话题回复需要单独同步。");
}
async function loadApprovals(more = false) {
  const request = ++state.approvalRequest;
  const offset = more ? state.approvalOffset : 0;
  const data = await api(`/api/approvals?topic=${state.topic}&limit=50&offset=${offset}`);
  if (request !== state.approvalRequest) return;
  if (!more) $("approval-list").replaceChildren();
  for (const task of data.items) {
    const row = el("button", undefined, `list-item${state.approval?.task_id === task.task_id ? " active" : ""}`);
    row.append(el("span", task.title, "item-label"), el("span", task.initiator_name || "发起人信息未返回", "item-meta"));
    for (const summary of task.summaries.slice(0, 2)) row.append(el("span", `${summary.key}：${summary.value}`, "item-meta"));
    row.onclick = () => {
      document.querySelectorAll("#approval-list .active").forEach((x) => x.classList.remove("active"));
      row.classList.add("active");
      openApproval(task).catch((e) => notice(errorMessage(e), true));
    };
    $("approval-list").append(row);
  }
  state.approvalOffset = offset + data.items.length;
  $("more-approvals").hidden = !data.has_more;
  if (!state.approvalOffset) empty($("approval-list"), "暂无已同步审批", "点击“同步审批”读取当前分类。没有记录也可能是尚未同步。");
}
function fieldList(fields) {
  const dl = el("dl", undefined, "field-list");
  for (const [name, value] of fields) {
    const row = el("div");
    row.append(el("dt", name), el("dd", typeof value === "object" ? JSON.stringify(value, null, 2) : String(value ?? "—")));
    dl.append(row);
  }
  return dl;
}
const statuses = { PENDING: "审批中", APPROVED: "已通过", REJECTED: "已拒绝", CANCELED: "已撤回", DELETED: "已删除" };
function renderApproval(task, result, request) {
  if (request !== state.detailRequest) return;
  const target = $("approval-detail");
  target.className = "";
  const refresh = el("button", "刷新详情", "text-button");
  refresh.onclick = () => busy(refresh, () => openApproval(task));
  target.replaceChildren(el("h2", task.title), refresh);
  if (!result?.data) { target.append(el("p", "详情尚未同步。权限不足或三方审批可能无法通过此接口读取。", "muted")); return; }
  const d = result.data;
  target.append(el("p", `最近读取：${date(result.synced_at)}`, "muted"), fieldList([["审批状态", statuses[d.status] || d.status], ["单据编号", d.serial_number], ["发起时间", date(Number(d.start_time) || 0)]]));
  target.append(el("h3", "申请内容"));
  if (Array.isArray(d.form)) target.append(fieldList(d.form.map((f) => [f.name || f.id || "字段", f.value])));
  else target.append(el("pre", typeof d.form === "string" ? d.form : JSON.stringify(d.form, null, 2)));
  target.append(el("h3", "当前节点"));
  if (d.current_nodes?.length) target.append(fieldList(d.current_nodes.map((n) => [n.node_name || n.node_id, `${n.type || ""} ${n.approvers?.map((a) => a.user_id).join("、") || ""}`])));
  else target.append(el("p", "没有当前节点信息。", "muted"));
  target.append(el("h3", "处理记录"));
  if (!d.operation_records?.length) target.append(el("p", "暂无处理记录。", "muted"));
  for (const record of d.operation_records || []) {
    const row = el("div", undefined, "timeline-item");
    row.append(el("strong", `${record.type} ${record.user_id || ""}`), el("p", record.comment || "—"), el("time", date(Number(record.create_time) || 0), "muted"));
    target.append(row);
  }
  target.append(rawDetails(d));
}
async function openApproval(task) {
  state.approval = task;
  const request = ++state.detailRequest;
  const path = `/api/approvals/${encodeURIComponent(task.instance_code)}`;
  const cached = await api(path);
  if (request !== state.detailRequest) return;
  renderApproval(task, cached, request);
  await api(`/api/sync/instances/${encodeURIComponent(task.instance_code)}`, "POST", {});
  renderApproval(task, await api(path), request);
}
async function loadRuns() {
  const data = await api("/api/sync-runs");
  $("sync-runs").replaceChildren();
  for (const run of data.items) {
    const row = el("div", undefined, `run ${run.status}`);
    row.append(el("span", run.resource, "resource"), el("span", { success: "已完成", partial: "部分完成", failed: "失败" }[run.status]), el("time", date(run.finished_at), "muted"));
    if (run.error_code) row.append(el("span", run.error_code));
    $("sync-runs").append(row);
  }
  if (!data.items.length) empty($("sync-runs"), "尚无同步记录", "完成飞书授权后，在对话或审批页面开始同步。");
}

$("login-form").onsubmit = async (event) => {
  event.preventDefault(); $("login-error").textContent = "";
  const button = event.currentTarget.querySelector("button");
  button.disabled = true;
  try { await api("/auth/login", "POST", { password: $("password").value }); $("password").value = ""; await refreshStatus(); await loadChats(); }
  catch (error) { $("login-error").textContent = error.message; }
  finally { button.disabled = false; }
};
async function pollDevice() {
  if (!state.status) return;
  if (Date.now() >= deviceExpiresAt) {
    $("device-status").textContent = "授权已过期，请重新点击连接飞书。";
    return;
  }
  try {
    const result = await api("/auth/feishu/poll", "POST", {});
    if (result.status === "pending") {
      deviceTimer = setTimeout(pollDevice, Math.max(1, result.interval || 5) * 1000);
    } else if (result.status === "connected") {
      $("device-authorization").hidden = true;
      await refreshStatus(); await loadChats();
      notice("飞书已授权，后台将自动同步会话和审批。");
    } else {
      const labels = { denied: "你已取消授权，可重新点击连接飞书。", expired: "授权已过期，请重新点击连接飞书。", failed: "授权未完成，请检查权限后重新连接。" };
      $("device-status").textContent = `${labels[result.status] || "请重新连接。"}${result.error_code ? `（${result.error_code}）` : ""}`;
    }
  } catch (error) {
    $("device-status").textContent = errorMessage(error);
    if (state.status) deviceTimer = setTimeout(pollDevice, 10000);
  }
}
$("connect").onclick = () => busy($("connect"), async () => {
  clearTimeout(deviceTimer);
  const result = await api("/auth/feishu/start", "POST", {});
  deviceExpiresAt = new Date(result.expires_at).getTime();
  $("device-code").textContent = result.user_code;
  $("device-link").href = result.verification_url;
  $("device-expiry").textContent = `${date(result.expires_at)} 前有效`;
  $("device-status").textContent = "等待你在飞书确认…";
  $("device-authorization").hidden = false;
  deviceTimer = setTimeout(pollDevice, result.interval * 1000);
});
$("logout").onclick = () => busy($("logout"), async () => { await api("/auth/logout", "POST", {}); window.location.reload(); });
function showView(view) {
  state.view = view;
  document.querySelectorAll("[data-view]").forEach((x) => x.classList.toggle("active", x.dataset.view === view));
  for (const name of ["chats", "approvals", "connection"]) $(`${name}-view`).hidden = name !== state.view;
  const labels = { chats: ["我的对话", "从最近的对话开始"], approvals: ["我的审批", "查看待办、已办和知会"], connection: ["连接与同步", "查看账号授权和数据更新情况"] };
  [$("page-title").textContent, $("subtitle").textContent] = labels[state.view];
}
document.querySelectorAll("[data-view]").forEach((button) => {
  button.onclick = () => {
    showView(button.dataset.view);
    const action = state.view === "chats" ? loadChats : state.view === "approvals" ? loadApprovals : loadRuns;
    action().catch((e) => notice(errorMessage(e), true));
  };
});
document.querySelectorAll("[data-topic]").forEach((button) => {
  button.onclick = () => {
    state.topic = button.dataset.topic; state.approval = null; state.detailRequest++;
    document.querySelectorAll("[data-topic]").forEach((x) => x.classList.toggle("active", x === button));
    empty($("approval-detail"), "选择一项审批", "查看表单、流程和处理记录。");
    updateSyncLabels(); loadApprovals().catch((e) => notice(errorMessage(e), true));
  };
});
function bindSync(id, path, body, render) { $(id).onclick = () => busy($(id), () => synchronize(path(), body(), render)); }
bindSync("sync-chats", () => "/api/sync/chats", () => ({}), loadChats);
bindSync("chat-restart", () => "/api/sync/chats", () => ({ restart: true }), loadChats);
bindSync("sync-approvals", () => `/api/sync/approvals/${state.topic}`, () => ({}), loadApprovals);
bindSync("approval-restart", () => `/api/sync/approvals/${state.topic}`, () => ({ restart: true }), loadApprovals);
const messagePath = () => state.thread ? `/api/sync/threads/${encodeURIComponent(state.thread)}` : `/api/sync/messages/${encodeURIComponent(state.chat.chat_id)}`;
bindSync("sync-messages", messagePath, () => ({ days: Number($("days").value) }), loadMessages);
bindSync("message-restart", messagePath, () => ({ days: Number($("days").value), restart: true }), loadMessages);
$("more-chats").onclick = () => busy($("more-chats"), () => loadChats(true));
$("more-messages").onclick = () => busy($("more-messages"), () => loadMessages(true));
$("more-approvals").onclick = () => busy($("more-approvals"), () => loadApprovals(true));
$("back-chat").onclick = () => openChat(state.chat).catch((e) => notice(errorMessage(e), true));
$("refresh-runs").onclick = () => busy($("refresh-runs"), loadRuns);
let searchTimer;
$("chat-search").oninput = () => { clearTimeout(searchTimer); searchTimer = setTimeout(() => loadChats().catch((e) => notice(errorMessage(e), true)), 250); };

(async () => {
  try { await refreshStatus(); await loadChats(); }
  catch (error) { if (error.code !== "login_required") notice(errorMessage(error), true); }
})();

let refreshing = false;
setInterval(async () => {
  if (!state.status || document.hidden || refreshing) return;
  refreshing = true;
  try {
    await refreshStatus();
    if (state.view === "chats") {
      if (state.chatOffset <= 50 && !$("more-chats").disabled) await loadChats();
      if (state.messageOffset <= 50) await loadMessages();
    } else if (state.view === "approvals") {
      if (state.approvalOffset <= 50) await loadApprovals();
    } else if (state.view === "connection") await loadRuns();
  } catch { /* Show connection failures on the next explicit operation. */ }
  finally { refreshing = false; }
}, 10000);

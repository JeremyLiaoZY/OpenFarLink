// OpenFarLink 桌面界面。所有操作经后台服务的本地接口完成，请求格式与命令行 ofl 相同。
"use strict";

const tauri = window.__TAURI__;
const REFRESH_MS = 2000;

let status = null;
let selected = null;
let lastError = null;

// 在浏览器中直接打开时（没有 Tauri）显示示例数据，便于调整界面
async function invoke(command, args) {
  if (tauri) return tauri.core.invoke(command, args);
  if (command === "qr") return "";
  return demo(args.request);
}

async function api(request) {
  const reply = await invoke("call", { request });
  if (reply.result === "error") throw new Error(reply.message);
  return reply;
}

// 用文本构造元素，不使用 innerHTML，避免设备名等内容被当作 HTML
function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : String(c));
  }
  return el;
}

const $ = (id) => document.getElementById(id);

// ── 对话框 ──

const dialog = $("dialog");

function openDialog(...children) {
  $("dialog-body").replaceChildren(...children);
  if (!dialog.open) dialog.showModal();
}

function closeDialog() {
  dialog.close();
}

function buttons(...list) {
  return h("div", { class: "buttons" }, ...list);
}

function cancelButton(text = "取消") {
  return h("button", { type: "button", class: "secondary", onclick: closeDialog }, text);
}

function errorLine() {
  return h("div", { class: "bad", id: "dialog-error" });
}

function showDialogError(e) {
  const el = $("dialog-error");
  if (el) el.textContent = e.message || String(e);
}

function confirmDialog(title, text, action, danger = true) {
  openDialog(
    h("h3", {}, title),
    h("p", {}, text),
    errorLine(),
    buttons(
      cancelButton(),
      h("button", {
        type: "button",
        class: danger ? "danger" : "",
        onclick: async () => {
          try {
            await action();
            closeDialog();
            refresh();
          } catch (e) {
            showDialogError(e);
          }
        },
      }, "确定"),
    ),
  );
}

// ── 操作 ──

function createNetwork() {
  const name = h("input", { type: "text", maxlength: "64", placeholder: "例如：家里" });
  openDialog(
    h("h3", {}, "创建网络"),
    h("label", {}, "网络名称", name),
    h("p", { class: "sub" }, "本机会成为该网络的管理员。虚拟 IP 地址段随机选取。"),
    errorLine(),
    buttons(cancelButton(), h("button", {
      type: "submit",
      onclick: async (ev) => {
        ev.preventDefault();
        try {
          const r = await api({ cmd: "create", name: name.value.trim(), range: null });
          selected = r.network;
          showPhrase(r.phrase);
          refresh();
        } catch (e) {
          showDialogError(e);
        }
      },
    }, "创建")),
  );
  name.focus();
}

function showPhrase(phrase) {
  const words = phrase.split(" ").map((w, i) => h("span", { "data-n": i + 1 }, w));
  openDialog(
    h("h3", {}, "恢复短语"),
    h("p", {}, "网络已创建。请把下面 24 个单词抄写在纸上并妥善保管，不要截图或存到网盘。"),
    h("div", { class: "phrase" }, words),
    h("p", { class: "warn" },
      "丢失后无法找回，也无法再任命或撤销管理员；拿到它的人可以控制整个网络。"),
    h("p", { class: "sub" },
      "抄写完成后，以管理员身份运行 ofl confirm-backup，从本机删除它。"),
    buttons(h("button", { type: "button", onclick: closeDialog }, "我已抄写")),
  );
}

function joinNetwork() {
  const link = h("textarea", { placeholder: "粘贴邀请链接" });
  openDialog(
    h("h3", {}, "加入网络"),
    h("label", {}, "邀请链接", link),
    errorLine(),
    buttons(cancelButton(), h("button", {
      type: "submit",
      onclick: async (ev) => {
        ev.preventDefault();
        try {
          const r = await api({ cmd: "join", link: link.value.trim() });
          selected = r.network;
          if (!r.waiting) {
            closeDialog();
          } else {
            openDialog(
              h("h3", {}, "等待批准"),
              h("p", {}, "已提交申请。请把本机指纹告诉管理员，供其核对："),
              h("p", { class: "mono" }, r.fingerprint),
              h("p", { class: "sub" }, "批准后会自动加入，可以关闭此窗口。"),
              buttons(h("button", { type: "button", onclick: closeDialog }, "好")),
            );
          }
          refresh();
        } catch (e) {
          showDialogError(e);
        }
      },
    }, "加入")),
  );
  link.focus();
}

function invite(net) {
  const pre = h("input", { type: "checkbox" });
  openDialog(
    h("h3", {}, `邀请设备加入“${net.name}”`),
    h("label", { class: "check" }, pre, "预授权：对方无需批准即可加入"),
    h("p", { class: "sub" },
      "默认需要你核对指纹后批准。预授权的链接只能使用一次，任何拿到它的人都能加入，请只通过可信的途径发送。"),
    errorLine(),
    buttons(cancelButton(), h("button", {
      type: "submit",
      onclick: async (ev) => {
        ev.preventDefault();
        try {
          const r = await api({
            cmd: "invite", network: net.id, preauthorized: pre.checked,
            hours: null, name: "", owner: "", ipv4: null,
          });
          await showLink(r.link, pre.checked);
          refresh();
        } catch (e) {
          showDialogError(e);
        }
      },
    }, "生成链接")),
  );
}

async function showLink(link, preauthorized) {
  const qr = h("div", { class: "qr" });
  try {
    // SVG 由本程序根据链接生成，不含外部内容
    qr.innerHTML = await invoke("qr", { text: link });
  } catch {
    qr.remove();
  }
  const copy = h("button", {
    type: "button",
    class: "secondary",
    onclick: async () => {
      await navigator.clipboard.writeText(link);
      copy.textContent = "已复制";
    },
  }, "复制链接");
  openDialog(
    h("h3", {}, "邀请链接"),
    h("textarea", { readonly: true }, link),
    qr,
    h("p", { class: "sub" }, preauthorized
      ? "对方打开 OpenFarLink，选择“加入网络”并粘贴链接，即可直接加入。"
      : "对方加入后，这里会出现申请。核对对方告诉你的指纹后再批准。"),
    buttons(copy, h("button", { type: "button", onclick: closeDialog }, "完成")),
  );
}

function approve(net, req) {
  const name = h("input", { type: "text", maxlength: "64", value: req.name });
  openDialog(
    h("h3", {}, "批准加入"),
    h("p", {}, "请先与对方核对指纹，一致后再批准："),
    h("p", { class: "mono" }, req.fingerprint),
    h("label", {}, "设备名", name),
    errorLine(),
    buttons(cancelButton(), h("button", {
      type: "submit",
      onclick: async (ev) => {
        ev.preventDefault();
        try {
          const n = name.value.trim();
          await api({ cmd: "approve", device: req.device, name: n && n !== req.name ? n : null });
          closeDialog();
          refresh();
        } catch (e) {
          showDialogError(e);
        }
      },
    }, "指纹一致，批准")),
  );
}

// ── 显示 ──

function memberName(m) {
  const name = m.name || m.id.slice(0, 8);
  return m.owner ? `${name}（${m.owner}）` : name;
}

function memberState(m) {
  if (m.me) return h("span", { class: "sub" }, "本机");
  if (m.standing === "expired") return h("span", { class: "bad" }, "证书已过期");
  if (m.standing === "suspended") return h("span", { class: "bad" }, "已暂停");
  if (m.path) {
    const rtt = m.rtt_ms == null ? "" : `，${m.rtt_ms.toFixed(1)} ms`;
    const cls = m.path.startsWith("直连") ? "ok" : "warn";
    return h("span", { class: cls }, m.path + rtt);
  }
  return h("span", { class: "sub" }, m.reason || "未连接");
}

function renderSidebar() {
  $("me").textContent = status ? `${status.name} · ${status.fingerprint}` : "";
  const nets = status ? status.networks : [];
  $("networks").replaceChildren(...nets.map((n) => {
    const online = n.members.filter((m) => !m.me && m.path).length;
    const others = n.members.filter((m) => !m.me).length;
    return h("button", {
      class: n.id === selected ? "active" : "",
      onclick: () => { selected = n.id; render(); },
    }, n.name, h("span", { class: "count" }, `${online}/${others}`));
  }));
  const joins = status ? status.joins : [];
  $("joins").replaceChildren(...joins.map((j) => h("div", { class: "notice" + (j.error ? " error" : "") },
    j.error ? `加入“${j.name}”失败：${j.error}` : `正在等待“${j.name}”的管理员批准`,
    h("button", {
      class: "link",
      onclick: () => api({ cmd: "cancel-join", network: j.network }).then(refresh, alertError),
    }, "取消"),
  )));
}

function renderBanner() {
  const items = [];
  if (lastError) items.push(h("div", { class: "notice error" }, lastError));
  if (status) {
    for (const n of status.notices) items.push(h("div", { class: "notice" }, n));
    if (status.assist.notice_needed) {
      items.push(h("div", { class: "notice" },
        "本机能从公网访问时，会帮助其他 OpenFarLink 用户的设备互相找到对方，并在对方无法直连时转发" +
        "两台设备之间端到端加密的数据。本机无法查看这些数据，也不会成为他人上网的出口。" +
        "转发默认不限流量，本机的公网地址会出现在公共节点名单中。" +
        "只关闭转发：ofl set relay-strangers off；全部关闭：ofl set assist-strangers off（需管理员身份）。",
        h("button", {
          class: "link",
          onclick: () => api({ cmd: "acknowledge" }).then(refresh, alertError),
        }, "知道了")));
    }
  }
  $("banner").replaceChildren(...items);
}

function renderNetwork(net) {
  const parts = [
    h("h1", {}, net.name),
    h("p", { class: "sub" },
      [net.range, net.domain && `设备名后缀 ${net.domain}`, net.admin && "本机是管理员"].filter(Boolean).join(" · ")),
  ];

  if (net.admin && net.requests.length) {
    parts.push(h("h2", {}, "加入申请"), h("table", {}, h("tbody", {}, net.requests.map((r) => h("tr", {},
      h("td", {}, r.name || "未命名设备", h("span", { class: "small mono" }, r.fingerprint)),
      h("td", { class: "row" },
        h("button", { onclick: () => approve(net, r) }, "核对并批准"),
        h("button", {
          class: "secondary",
          onclick: () => confirmDialog("拒绝申请", `拒绝“${r.name || r.fingerprint}”加入？`,
            () => api({ cmd: "deny", device: r.device })),
        }, "拒绝")),
    )))));
  }

  parts.push(h("h2", {}, "设备"));
  parts.push(h("table", {},
    h("thead", {}, h("tr", {}, h("th", {}, "名称"), h("th", {}, "虚拟 IP"), h("th", {}, "连接"), net.admin && h("th", {}))),
    h("tbody", {}, net.members.map((m) => h("tr", {},
      h("td", {}, memberName(m), m.admin && h("span", { class: "small" }, "管理员"),
        m.dns_name && h("span", { class: "small mono" }, m.dns_name),
        m.subnets.length > 0 && h("span", { class: "small" }, `发布网段 ${m.subnets.join("、")}`)),
      h("td", { class: "mono" }, m.ipv4 || ""),
      h("td", {}, memberState(m)),
      net.admin && h("td", {}, !m.me && h("button", {
        class: "link",
        onclick: () => confirmDialog("移除设备", `把“${memberName(m)}”移出网络“${net.name}”？它会立即断开。`,
          () => api({ cmd: "remove", network: net.id, device: m.id })),
      }, "移除")),
    ))),
  ));

  const access = net.default_deny
    ? `设备之间默认不能互访，有 ${net.rules.length} 条放行规则`
    : "设备之间可以互相访问";
  parts.push(h("h2", {}, "访问控制"), h("p", {}, access));
  if (net.default_deny && net.rules.length) {
    parts.push(h("table", {}, h("tbody", {}, net.rules.map((r, i) => h("tr", {},
      h("td", {}, `${i + 1}`), h("td", {}, `${r.from} → ${r.to}`), h("td", {}, r.protocol), h("td", {}, `端口 ${r.ports}`),
    )))));
  }
  parts.push(h("p", { class: "sub" }, "修改访问规则、子网和广播转发请使用命令行 ofl rule 和 ofl policy。"));

  const actions = [];
  if (net.admin) actions.push(h("button", { onclick: () => invite(net) }, "邀请设备"));
  actions.push(h("button", {
    class: "danger",
    onclick: () => confirmDialog("退出网络", `退出“${net.name}”？之后需要重新邀请才能加入。`,
      () => api({ cmd: "leave", network: net.id })),
  }, "退出网络"));
  parts.push(h("div", { class: "row actions" }, actions));
  return parts;
}

function render() {
  renderSidebar();
  renderBanner();
  const content = $("content");
  if (!status) {
    content.replaceChildren(h("div", { class: "empty" }, "正在连接后台服务……"));
    return;
  }
  const net = status.networks.find((n) => n.id === selected) || status.networks[0];
  if (!net) {
    content.replaceChildren(h("div", { class: "empty" },
      h("p", {}, "本机尚未加入任何网络。"),
      h("p", { class: "sub" }, "在第一台设备上创建网络，再从它邀请其他设备。")));
    return;
  }
  selected = net.id;
  content.replaceChildren(...renderNetwork(net));
}

function alertError(e) {
  lastError = e.message || String(e);
  render();
}

async function refresh() {
  try {
    status = await api({ cmd: "status" });
    lastError = null;
  } catch (e) {
    status = null;
    lastError = e.message || String(e);
  }
  render();
}

$("create").addEventListener("click", createNetwork);
$("join").addEventListener("click", joinNetwork);
refresh();
setInterval(() => { if (!dialog.open) refresh(); }, REFRESH_MS);

// ── 示例数据，仅在浏览器中预览时使用 ──

function demo(request) {
  if (request.cmd !== "status") return { result: "error", message: "预览模式不能执行操作" };
  const member = (name, ip, extra) => ({
    id: Math.random().toString(16).slice(2).padEnd(64, "0"), name, owner: "", fingerprint: "1a2b-3c4d-5e6f-7a8b",
    ipv4: ip, ipv6: "", dns_name: `${name}.home.ofl.internal`, subnets: [], inactive_subnets: [],
    admin: false, me: false, standing: "member", expires: 0, path: null, rtt_ms: null, reason: null, ...extra,
  });
  return {
    result: "status", version: "0.1.0", device: "", name: "办公室电脑", fingerprint: "9f3e-21aa-07c4-b6d0",
    joins: [], nodes: [], forwards: [], notices: [],
    assist: { notice_needed: false },
    networks: [{
      id: "demo", name: "家里", range: "10.60.56.0/24", admin: true, standing: "member", interface: "ofl-demo",
      domain: "home.ofl.internal", invites: [], nodes: [], relay: "any", own_nodes_only: false,
      default_deny: true, broadcast: false, broadcast_ports: [],
      rules: [{ from: "@小王", to: "nas", protocol: "tcp", ports: "22,445" }],
      requests: [{ device: "x", name: "新笔记本", fingerprint: "77aa-1234-beef-0001" }],
      members: [
        member("办公室电脑", "10.60.56.2", { me: true, admin: true }),
        member("nas", "10.60.56.3", { path: "直连 203.0.113.7:41641", rtt_ms: 8.4, subnets: ["192.168.1.0/24"] }),
        member("笔记本", "10.60.56.4", { owner: "小王", path: "经节点 3f2a 转发", rtt_ms: 46.2 }),
        member("旧电脑", "10.60.56.5", { reason: "对方离线" }),
      ],
    }],
  };
}

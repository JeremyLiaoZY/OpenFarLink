// OpenFarLink 桌面界面。所有操作经后台服务的本地接口完成，请求格式与命令行 ofl 相同。
"use strict";

const tauri = window.__TAURI__;
const REFRESH_MS = 2000;

let status = null;
// 当前页面：某个网络（及其中的分页、设备），或本机
let view = { page: "network", net: null, tab: "devices", device: null };
let lastError = null;
// 预览用的示例数据
let sample = null;
let checkerCache = null;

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
    else if (k === "value") el.value = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : String(c));
  }
  return el;
}

const $ = (id) => document.getElementById(id);

function select(options, value) {
  const el = h("select", {}, options.map(([v, text]) => h("option", { value: v }, text)));
  if (value !== undefined && value !== null) el.value = value;
  return el;
}

// ── 对话框 ──

const dialog = $("dialog");

function openDialog(...children) {
  $("dialog-body").replaceChildren(...children.flat().filter((c) => c !== null && c !== undefined && c !== false));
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

// 提交按钮：执行操作，成功后关闭对话框并刷新，失败时在对话框中显示原因。
// 操作返回 false 时不关闭，用于接着显示下一步
function submit(text, action, cls = "") {
  return h("button", {
    type: "submit",
    class: cls,
    onclick: async (ev) => {
      ev.preventDefault();
      try {
        if ((await action()) !== false) closeDialog();
        refresh();
      } catch (e) {
        showDialogError(e);
      }
    },
  }, text);
}

function confirmDialog(title, text, action, danger = true) {
  openDialog(
    h("h3", {}, title),
    h("p", {}, text),
    errorLine(),
    buttons(cancelButton(), submit("确定", action, danger ? "danger" : "")),
  );
}

function copyButton(text, label = "复制") {
  const b = h("button", {
    type: "button",
    class: "secondary",
    onclick: async () => {
      await navigator.clipboard.writeText(text);
      b.textContent = "已复制";
    },
  }, label);
  return b;
}

// ── 服务与访问规则 ──

// 常用服务。界面上显示名称，端口只在“自定义”时出现。`local` 为端口转发时建议的本机端口
const SERVICES = [
  { key: "rdp", name: "远程桌面", protocol: "tcp", ports: "3389", local: 13389 },
  { key: "ssh", name: "SSH", protocol: "tcp", ports: "22", local: 2222 },
  { key: "smb", name: "文件共享", protocol: "tcp", ports: "445" },
  { key: "web", name: "网页", protocol: "tcp", ports: "80,443" },
  { key: "vnc", name: "VNC 远程控制", protocol: "tcp", ports: "5900", local: 15900 },
  { key: "ping", name: "Ping", protocol: "icmp", ports: "" },
  { key: "all", name: "全部服务", protocol: "", ports: "" },
];

// 规则的可编辑形式，与后台的 RuleSpec 相同
function specOf(r) {
  return {
    from: r.from_key || null,
    to: r.to_key || null,
    protocol: r.protocol === "any" ? null : r.protocol,
    ports: r.ports === "全部" ? null : r.ports,
  };
}

function serviceOf(spec) {
  return SERVICES.find((s) => s.protocol === (spec.protocol || "") && s.ports === (spec.ports || ""));
}

function serviceName(spec) {
  const s = serviceOf(spec);
  if (s) return s.name;
  if (spec.protocol === "icmp") return "Ping";
  const proto = spec.protocol ? spec.protocol.toUpperCase() : "任意协议";
  return spec.ports ? `${proto} 端口 ${spec.ports}` : `${proto} 全部端口`;
}

function owners(net) {
  return [...new Set(net.members.map((m) => m.owner).filter(Boolean))].sort();
}

function member(net, id) {
  return net.members.find((m) => m.id === id);
}

// 规则中“谁”的说明：任何设备、某人的所有设备或某台设备
function whoName(net, key) {
  if (!key) return "任何设备";
  if (key.startsWith("@")) return `${key.slice(1)} 的所有设备`;
  const m = member(net, key);
  return m ? memberName(m) : `已移除的设备 ${key.slice(0, 8)}`;
}

function whoOptions(net) {
  return [
    ["", "任何设备"],
    ...owners(net).map((o) => [`@${o}`, `${o} 的所有设备`]),
    ...net.members.filter((m) => m.name).map((m) => [m.id, memberName(m)]),
  ];
}

// 服务选择：常用服务加“自定义端口”。返回元素、读取结果的函数和下拉框
function servicePicker(spec, { allowAll = true, allowPing = true } = {}) {
  const list = SERVICES.filter((s) => (allowAll || s.key !== "all") && (allowPing || s.key !== "ping"));
  const current = serviceOf(spec);
  const kind = select([...list.map((s) => [s.key, s.name]), ["custom", "自定义端口…"]],
    current && list.includes(current) ? current.key : "custom");
  const proto = select([["tcp", "TCP"], ["udp", "UDP"]], spec.protocol === "udp" ? "udp" : "tcp");
  const ports = h("input", { type: "text", placeholder: "例如 8080 或 8000-8100", value: current ? "" : spec.ports || "" });
  const custom = h("div", { class: "row" }, proto, ports);
  const sync = () => { custom.hidden = kind.value !== "custom"; };
  kind.addEventListener("change", sync);
  sync();
  const read = () => {
    if (kind.value !== "custom") {
      const s = SERVICES.find((x) => x.key === kind.value);
      return { protocol: s.protocol || null, ports: s.ports || null, service: s };
    }
    const p = ports.value.replace(/\s/g, "");
    if (!p) throw new Error("请填写端口");
    return { protocol: proto.value, ports: p, service: null };
  };
  return { el: h("div", { class: "stack" }, kind, custom), read, kind, ports };
}

async function saveAccess(net, changes) {
  await api({
    cmd: "access", network: net.id, base: net.policy_version,
    default_deny: changes.defaultDeny ?? null, rules: changes.rules ?? null,
  });
}

// 添加或修改一条规则。`index` 为空时添加，`preset` 预先填好部分内容
function editRule(net, index, preset = {}) {
  const old = index == null ? { ...preset } : specOf(net.rules[index]);
  const from = select(whoOptions(net), old.from || "");
  const to = select(whoOptions(net), old.to || "");
  const service = servicePicker(old);
  openDialog(
    h("h3", {}, index == null ? "允许访问" : "修改规则"),
    h("label", {}, "谁", from),
    h("label", {}, "可以访问", to),
    h("label", {}, "使用", service.el),
    h("p", { class: "sub" }, "只需放行发起访问的一方，对方的回应会自动放行。"),
    errorLine(),
    buttons(cancelButton(), submit("保存", async () => {
      const s = service.read();
      const spec = { from: from.value || null, to: to.value || null, protocol: s.protocol, ports: s.ports };
      if (spec.from && spec.from === spec.to && !spec.from.startsWith("@")) {
        throw new Error("访问方和被访问方是同一台设备");
      }
      const rules = net.rules.map(specOf);
      if (index == null) rules.push(spec); else rules[index] = spec;
      await saveAccess(net, { rules });
    })),
  );
}

function removeRule(net, index) {
  const spec = specOf(net.rules[index]);
  confirmDialog("删除规则",
    `不再允许${whoName(net, spec.from)}访问${whoName(net, spec.to)}的${serviceName(spec)}？`,
    () => saveAccess(net, { rules: net.rules.map(specOf).filter((_, i) => i !== index) }));
}

// 切换到按需开放：说明影响，并可一并加入常用的规则
function switchToDeny(net) {
  const ping = h("input", { type: "checkbox", checked: true });
  const names = owners(net);
  const same = h("input", { type: "checkbox" });
  const me = net.members.find((m) => m.me);
  const mine = h("input", { type: "checkbox", checked: true });
  openDialog(
    h("h3", {}, "改为按需开放"),
    h("p", {}, "改为按需开放后，设备之间只有规则放行的访问才能进行，其他正在进行的访问会中断。" +
      "设备之间仍保持连接，管理网络不受影响，随时可以改回全部互通。"),
    net.rules.length > 0 && h("p", { class: "sub" }, `现有的 ${net.rules.length} 条规则会开始生效。`),
    h("p", {}, "同时加入以下规则："),
    h("label", { class: "check" }, ping, "所有设备之间可以互相 Ping，便于排查"),
    me && h("label", { class: "check" }, mine, `本机（${memberName(me)}）可以访问所有设备`),
    names.length > 0 && h("label", { class: "check" }, same,
      `同一个人的设备之间可以互相访问（${names.join("、")}）`),
    errorLine(),
    buttons(cancelButton(), submit("改为按需开放", async () => {
      const rules = net.rules.map(specOf);
      const add = (spec) => {
        if (!rules.some((r) => JSON.stringify(r) === JSON.stringify(spec))) rules.push(spec);
      };
      if (ping.checked) add({ from: null, to: null, protocol: "icmp", ports: null });
      if (me && mine.checked) add({ from: me.id, to: null, protocol: null, ports: null });
      if (same.checked) for (const o of names) add({ from: `@${o}`, to: `@${o}`, protocol: null, ports: null });
      await saveAccess(net, { defaultDeny: true, rules });
    })),
  );
}

function switchToOpen(net) {
  confirmDialog("改为全部互通",
    "所有设备都能互相访问。现有规则会保留，改回按需开放时重新生效。",
    () => saveAccess(net, { defaultDeny: false }), false);
}

// ── 网络操作 ──

function createNetwork() {
  const name = h("input", { type: "text", maxlength: "64", placeholder: "例如：家里" });
  openDialog(
    h("h3", {}, "创建网络"),
    h("label", {}, "网络名称", name),
    h("p", { class: "sub" }, "本机会成为该网络的管理员。虚拟 IP 地址段随机选取。"),
    errorLine(),
    buttons(cancelButton(), submit("创建", async () => {
      const r = await api({ cmd: "create", name: name.value.trim(), range: null });
      view = { page: "network", net: r.network, tab: "devices", device: null };
      showPhrase(r.phrase);
      return false;
    })),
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
    buttons(cancelButton(), submit("加入", async () => {
      const r = await api({ cmd: "join", link: link.value.trim() });
      view = { page: "network", net: r.network, tab: "devices", device: null };
      if (!r.waiting) return true;
      openDialog(
        h("h3", {}, "等待批准"),
        h("p", {}, "已提交申请。请把本机指纹告诉管理员，供其核对："),
        h("p", { class: "mono" }, r.fingerprint),
        h("p", { class: "sub" }, "批准后会自动加入，可以关闭此窗口。"),
        buttons(h("button", { type: "button", onclick: closeDialog }, "好")),
      );
      return false;
    })),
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
    buttons(cancelButton(), submit("生成链接", async () => {
      const r = await api({
        cmd: "invite", network: net.id, preauthorized: pre.checked,
        hours: null, name: "", owner: "", ipv4: null,
      });
      await showLink(r.link, pre.checked);
      return false;
    })),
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
  openDialog(
    h("h3", {}, "邀请链接"),
    h("textarea", { readonly: true }, link),
    qr,
    h("p", { class: "sub" }, preauthorized
      ? "对方打开 OpenFarLink，选择“加入网络”并粘贴链接，即可直接加入。"
      : "对方加入后，这里会出现申请。核对对方告诉你的指纹后再批准。"),
    buttons(copyButton(link, "复制链接"), h("button", { type: "button", onclick: closeDialog }, "完成")),
  );
}

function ownerInput(net, value = "") {
  const id = "owners-list";
  return [
    h("input", { type: "text", maxlength: "64", list: id, value, placeholder: "例如：小王，可留空" }),
    h("datalist", { id }, owners(net).map((o) => h("option", { value: o }))),
  ];
}

function approve(net, req) {
  const name = h("input", { type: "text", maxlength: "64", value: req.name });
  const [owner, list] = ownerInput(net);
  openDialog(
    h("h3", {}, "批准加入"),
    h("p", {}, "请先与对方核对指纹，一致后再批准："),
    h("p", { class: "mono" }, req.fingerprint),
    h("label", {}, "设备名", name),
    h("label", {}, "这是谁的设备", owner, list),
    h("p", { class: "sub" }, "填写后，访问规则可以按人放行，例如“允许小王的所有设备访问 NAS”。"),
    errorLine(),
    buttons(cancelButton(), submit("指纹一致，批准", async () => {
      const n = name.value.trim();
      await api({ cmd: "approve", device: req.device, name: n && n !== req.name ? n : null });
      const o = owner.value.trim();
      if (o) {
        await api({ cmd: "update", network: net.id, device: req.device, name: null, owner: o, ipv4: null, subnets: null });
      }
    })),
  );
}

function editMember(net, m) {
  const name = h("input", { type: "text", maxlength: "64", value: m.name });
  const [owner, list] = ownerInput(net, m.owner);
  openDialog(
    h("h3", {}, "修改设备"),
    h("label", {}, "设备名", name),
    h("label", {}, "这是谁的设备", owner, list),
    errorLine(),
    buttons(cancelButton(), submit("保存", async () => {
      const n = name.value.trim();
      if (!n) throw new Error("设备名不能为空");
      const o = owner.value.trim();
      await api({
        cmd: "update", network: net.id, device: m.id,
        name: n === m.name ? null : n, owner: o === m.owner ? null : o, ipv4: null, subnets: null,
      });
    })),
  );
}

// ── 显示 ──

function memberName(m) {
  return m.name || m.id.slice(0, 8);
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

function go(change) {
  view = { ...view, ...change };
  render();
}

function facts(list) {
  return h("dl", { class: "facts" }, list.flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, v)]));
}

function renderSidebar() {
  $("me").textContent = status ? `${status.name} · ${status.fingerprint}` : "";
  const nets = status ? status.networks : [];
  const items = nets.map((n) => {
    const online = n.members.filter((m) => !m.me && m.path).length;
    const others = n.members.filter((m) => !m.me).length;
    return h("button", {
      class: view.page === "network" && n.id === view.net ? "active" : "",
      onclick: () => go({ page: "network", net: n.id, tab: "devices", device: null }),
    }, n.name, h("span", { class: "count" }, `${online}/${others}`));
  });
  if (status) {
    items.push(h("button", {
      class: "local" + (view.page === "local" ? " active" : ""),
      onclick: () => go({ page: "local", device: null }),
    }, "本机"));
  }
  $("networks").replaceChildren(...items);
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
        "转发默认不限流量，本机的公网地址会出现在公共节点名单中。可在“本机”页中调整。",
        h("button", {
          class: "link",
          onclick: () => api({ cmd: "acknowledge" }).then(refresh, alertError),
        }, "知道了")));
    }
  }
  $("banner").replaceChildren(...items);
}

function tabs() {
  const list = [["devices", "设备"], ["access", "访问控制"], ["settings", "网络设置"]];
  return h("div", { class: "tabs" }, list.map(([key, text]) => h("button", {
    class: view.tab === key ? "active" : "",
    onclick: () => go({ tab: key, device: null }),
  }, text)));
}

function renderNetwork(net) {
  const parts = [
    h("h1", {}, net.name),
    h("p", { class: "sub" },
      [net.range, net.domain && `设备名后缀 ${net.domain}`, net.admin ? "本机是管理员" : "只有管理员能修改设置"]
        .filter(Boolean).join(" · ")),
    tabs(),
  ];
  const m = view.device && member(net, view.device);
  if (m) parts.push(...renderDevice(net, m));
  else if (view.tab === "access") parts.push(...renderAccess(net));
  else if (view.tab === "settings") parts.push(...renderSettings(net));
  else parts.push(...renderDevices(net));
  return parts;
}

function renderDevices(net) {
  const parts = [];
  const asks = net.admin ? net.members.flatMap((m) => m.offered_subnets
    .filter((s) => !m.subnets.includes(s)).map((s) => ({ m, s }))) : [];
  if (asks.length) {
    parts.push(h("h2", {}, "共享局域网的申请"), h("table", {}, h("tbody", {}, asks.map(({ m, s }) => h("tr", {},
      h("td", {}, `${memberName(m)} 请求共享 `, h("span", { class: "mono" }, s)),
      h("td", { class: "row end" }, h("button", { onclick: () => approveSubnet(net, m, s) }, "批准")),
    )))));
  }
  if (net.admin && net.requests.length) {
    parts.push(h("h2", {}, "加入申请"), h("table", {}, h("tbody", {}, net.requests.map((r) => h("tr", {},
      h("td", {}, r.name || "未命名设备", h("span", { class: "small mono" }, r.fingerprint)),
      h("td", { class: "row end" },
        h("button", { onclick: () => approve(net, r) }, "核对并批准"),
        h("button", {
          class: "secondary",
          onclick: () => confirmDialog("拒绝申请", `拒绝“${r.name || r.fingerprint}”加入？`,
            () => api({ cmd: "deny", device: r.device })),
        }, "拒绝")),
    )))));
  }

  parts.push(h("h2", {}, "设备"));
  parts.push(h("table", { class: "clickable" },
    h("thead", {}, h("tr", {}, h("th", {}, "名称"), h("th", {}, "虚拟 IP"), h("th", {}, "连接"))),
    h("tbody", {}, net.members.map((m) => h("tr", { onclick: () => go({ device: m.id }) },
      h("td", {}, memberName(m),
        m.owner && h("span", { class: "tag" }, m.owner),
        m.admin && h("span", { class: "tag" }, "管理员"),
        m.dns_name && h("span", { class: "small mono" }, m.dns_name)),
      h("td", { class: "mono" }, m.ipv4 || ""),
      h("td", {}, memberState(m)),
    ))),
  ));
  parts.push(h("p", { class: "sub" }, "点击设备查看详情和谁能访问它。"));
  if (net.admin) parts.push(h("div", { class: "row actions" }, h("button", { onclick: () => invite(net) }, "邀请设备")));

  const lans = net.members.flatMap((m) => m.subnets.map((s) => ({ m, s })));
  if (lans.length) {
    parts.push(h("h2", {}, "可访问的局域网"));
    parts.push(h("p", { class: "sub" }, "这些设备共享了所在的局域网，可以直接访问其中没有安装 OpenFarLink 的设备，例如打印机、摄像头。"));
    parts.push(h("table", {}, h("tbody", {}, lans.map(({ m, s }) => h("tr", {},
      h("td", { class: "mono" }, s),
      h("td", {}, `经 ${memberName(m)}`),
      h("td", {}, subnetState(m, s)))))));
  }

  return parts;
}

// ── 子网路由 ──

function subnetState(m, s) {
  const approved = m.subnets.includes(s);
  const offered = m.offered_subnets.includes(s);
  if (approved && offered) {
    return m.inactive_subnets.includes(s)
      ? h("span", { class: "bad" }, "未生效：与网络地址段或其他设备共享的网段重叠")
      : h("span", { class: "ok" }, "可以访问");
  }
  if (approved) return h("span", { class: "warn" }, "已批准，等待该设备开启共享");
  return h("span", { class: "warn" }, "等待管理员批准");
}

function setSubnets(net, m, list) {
  return api({ cmd: "update", network: net.id, device: m.id, name: null, owner: null, ipv4: null, subnets: list });
}

function approveSubnet(net, m, s) {
  confirmDialog("批准共享局域网",
    `批准后，网络中的其他设备可以访问“${memberName(m)}”所在的局域网 ${s}。访问规则同样适用。`,
    () => setSubnets(net, m, [...m.subnets, s]), false);
}

function renderSubnets(net, m) {
  const all = [...new Set([...m.subnets, ...m.offered_subnets])];
  if (!all.length) {
    return m.me ? [h("h2", {}, "共享的局域网"), h("p", { class: "sub" }, "本机没有共享所在的局域网，可在“本机”页中设置。")] : [];
  }
  return [
    h("h2", {}, "共享的局域网"),
    h("table", {}, h("tbody", {}, all.map((s) => h("tr", {},
      h("td", { class: "mono" }, s),
      h("td", {}, subnetState(m, s)),
      net.admin && h("td", { class: "row end" }, m.subnets.includes(s)
        ? h("button", {
          class: "link danger-text",
          onclick: () => confirmDialog("取消批准", `其他设备将不能再经“${memberName(m)}”访问 ${s}。`,
            () => setSubnets(net, m, m.subnets.filter((x) => x !== s))),
        }, "取消批准")
        : h("button", { class: "link", onclick: () => approveSubnet(net, m, s) }, "批准")),
    )))),
  ];
}

// 适用于某台设备的规则：直接指向它、指向它的归属或任何设备
function rulesFor(net, m) {
  return net.rules.map((r, i) => ({ spec: specOf(r), i }))
    .filter(({ spec }) => !spec.to || spec.to === m.id || (m.owner && spec.to === `@${m.owner}`));
}

function ruleActions(net, i) {
  if (!net.admin) return null;
  return h("td", { class: "row end" },
    h("button", { class: "link", onclick: () => editRule(net, i) }, "修改"),
    h("button", { class: "link danger-text", onclick: () => removeRule(net, i) }, "删除"));
}

function renderDevice(net, m) {
  const parts = [
    h("div", { class: "row" }, h("button", { class: "link back", onclick: () => go({ device: null }) }, "← 全部设备")),
    h("h2", {}, memberName(m), m.me && h("span", { class: "tag" }, "本机"), m.admin && h("span", { class: "tag" }, "管理员")),
    facts([
      ["归属", m.owner || "未设置"],
      ["虚拟 IP", m.ipv4 || "无"],
      ["设备名", m.dns_name || "无"],
      ["指纹", m.fingerprint],
      ["连接", memberState(m)],
    ]),
  ];
  if (net.admin) {
    parts.push(h("div", { class: "row" },
      h("button", { class: "secondary", onclick: () => editMember(net, m) }, "修改名称和归属"),
      !m.me && h("button", {
        class: "danger",
        onclick: () => confirmDialog("移除设备", `把“${memberName(m)}”移出网络“${net.name}”？它会立即断开。`,
          async () => { await api({ cmd: "remove", network: net.id, device: m.id }); view.device = null; }),
      }, "移出网络")));
  }

  parts.push(...renderSubnets(net, m));

  parts.push(h("h2", {}, "谁能访问这台设备"));
  if (!net.default_deny) {
    parts.push(h("p", {}, "网络设为全部互通，所有设备都能访问它。"));
    if (net.admin) parts.push(h("p", { class: "sub" }, "想只允许部分设备访问，请在“访问控制”中改为按需开放。"));
  } else {
    const list = rulesFor(net, m);
    if (!list.length) parts.push(h("p", {}, "其他设备不能主动访问它。它主动发起的访问不受影响。"));
    else {
      parts.push(h("table", {}, h("tbody", {}, list.map(({ spec, i }) => h("tr", {},
        h("td", {}, whoName(net, spec.from)),
        h("td", {}, serviceName(spec)),
        h("td", { class: "sub" }, spec.to === m.id ? "" : `规则对象：${whoName(net, spec.to)}`),
        ruleActions(net, i),
      )))));
    }
    if (net.admin) {
      parts.push(h("div", { class: "row actions" },
        h("button", { onclick: () => editRule(net, null, { to: m.id }) }, "允许访问")));
    }
  }
  return parts;
}

function syncNote(net) {
  const others = net.members.filter((m) => !m.me && m.standing === "member");
  const offline = others.filter((m) => !m.path).length;
  return h("p", { class: "sub" }, offline
    ? `修改会立即送达在线的设备，${offline} 台离线设备在下次连接时生效。`
    : "修改会立即送达所有设备。");
}

function renderAccess(net) {
  const parts = [h("h2", {}, "访问模式")];
  const mode = (deny, title, text) => h("div", { class: "choice" + (net.default_deny === deny ? " active" : "") },
    h("div", {}, h("strong", {}, title), h("div", { class: "sub" }, text)),
    net.default_deny === deny ? h("span", { class: "ok" }, "当前")
      : net.admin && h("button", {
        class: "secondary",
        onclick: () => (deny ? switchToDeny(net) : switchToOpen(net)),
      }, "改用"));
  parts.push(mode(false, "全部互通", "网络中的设备可以互相访问，适合只有自己设备的网络。"));
  parts.push(mode(true, "按需开放", "只有规则放行的访问才能进行，适合与家人、同事共用的网络。"));

  if (net.default_deny) {
    parts.push(h("h2", {}, "放行的访问"));
    if (!net.rules.length) parts.push(h("p", {}, "还没有规则，设备之间不能主动互访。"));
    else {
      parts.push(h("table", {},
        h("thead", {}, h("tr", {}, h("th", {}, "谁"), h("th", {}, "可以访问"), h("th", {}, "使用"), net.admin && h("th", {}))),
        h("tbody", {}, net.rules.map((r, i) => {
          const spec = specOf(r);
          return h("tr", {},
            h("td", {}, whoName(net, spec.from)),
            h("td", {}, whoName(net, spec.to)),
            h("td", {}, serviceName(spec)),
            ruleActions(net, i));
        }))));
    }
    if (net.admin) {
      parts.push(h("div", { class: "row actions" }, h("button", { onclick: () => editRule(net, null) }, "允许访问")));
      parts.push(syncNote(net));
    }
  } else if (net.rules.length) {
    parts.push(h("p", { class: "sub" }, `已保存 ${net.rules.length} 条规则，改为按需开放后生效。`));
  }

  parts.push(h("h2", {}, "为什么连不上"));
  // 定时刷新时保留已填写的内容和检查结果，设备或规则变化时才重建
  const key = [net.id, net.policy_version, ...net.members.map((m) => m.id + m.name)].join();
  if (!checkerCache || checkerCache.key !== key) checkerCache = { key, el: checker(net) };
  parts.push(checkerCache.el);
  return parts;
}

// 检查一台设备能否访问另一台设备的某项服务，结论由后台按实际规则给出
function checker(net) {
  const devices = net.members.filter((m) => m.name).map((m) => [m.id, memberName(m)]);
  const me = net.members.find((m) => m.me);
  const from = select(devices, me && me.id);
  const to = select(devices, (net.members.find((m) => !m.me) || {}).id);
  const service = servicePicker({ protocol: "tcp", ports: "3389" }, { allowAll: false });
  const result = h("div", { class: "result" });
  const run = async () => {
    result.replaceChildren();
    try {
      const s = service.read();
      const first = (s.ports || "").split(/[,-]/)[0];
      const port = first ? Number(first) : 0;
      if (s.protocol !== "icmp" && !(port >= 1 && port <= 65535)) throw new Error("端口无效");
      const r = await api({ cmd: "check", network: net.id, from: from.value, to: to.value, protocol: s.protocol, port });
      result.append(h("p", { class: r.allowed ? "ok" : "bad" }, r.allowed ? "可以访问" : "不能访问", "：", r.reason));
      const target = member(net, to.value);
      if (r.allowed && target && !target.me && !target.path) {
        result.append(h("p", { class: "sub" }, `规则允许，但“${memberName(target)}”目前未连接：${target.reason || "可能已离线"}`));
      }
      if (!r.allowed && net.admin && net.default_deny) {
        result.append(h("button", {
          class: "secondary",
          onclick: () => editRule(net, null, { from: from.value, to: to.value, protocol: s.protocol, ports: s.ports }),
        }, "添加规则放行"));
      }
      if (r.allowed && s.protocol !== "icmp") {
        result.append(h("p", { class: "sub" }, "如果仍然连不上，请检查对方的系统防火墙是否允许该端口，以及服务是否在运行。"));
      }
    } catch (e) {
      result.append(h("p", { class: "bad" }, e.message || String(e)));
    }
  };
  return h("div", { class: "card" },
    h("div", { class: "grid" },
      h("label", {}, "从", from),
      h("label", {}, "访问", to),
      h("label", {}, "使用", service.el)),
    h("div", { class: "row" }, h("button", { type: "button", onclick: run }, "检查")),
    result);
}

function setPolicy(net, change) {
  return api({
    cmd: "policy", network: net.id, relay: null, own_nodes_only: null, cert_days: null,
    default_deny: null, broadcast: null, broadcast_ports: null, ...change,
  });
}

function renderSettings(net) {
  const parts = [h("h2", {}, "局域网发现")];
  parts.push(h("div", { class: "choice" + (net.broadcast ? " active" : "") },
    h("div", {},
      h("strong", {}, "让局域网发现跨地点工作"),
      h("div", { class: "sub" },
        "转发 mDNS 和 SSDP 报文，让投屏、打印机、共享文件夹等在不同地点的设备之间也能互相发现。会增加少量流量。")),
    net.admin
      ? h("button", {
        class: net.broadcast ? "secondary" : "",
        onclick: () => setPolicy(net, { broadcast: !net.broadcast }).then(refresh, alertError),
      }, net.broadcast ? "关闭" : "开启")
      : h("span", { class: net.broadcast ? "ok" : "sub" }, net.broadcast ? "已开启" : "未开启")));
  if (net.broadcast) {
    const ports = net.broadcast_ports.join(", ");
    parts.push(h("p", { class: "sub" },
      ports ? `另外转发这些 UDP 端口的广播：${ports}。` : "局域网游戏等使用其他端口广播的软件，可在高级设置中添加。",
      net.admin && h("button", { class: "link", onclick: () => editBroadcastPorts(net) }, "高级设置")));
  }

  if (net.admin) {
    parts.push(h("h2", {}, "邀请"));
    const now = Date.now() / 1000;
    const invites = net.invites.filter((i) => i.expires > now);
    parts.push(h("p", {}, invites.length ? `有 ${invites.length} 个邀请链接尚未使用。` : "没有尚未使用的邀请链接。"));
    if (invites.length) {
      parts.push(h("table", {}, h("tbody", {}, invites.map((i) => h("tr", {},
        h("td", {}, i.preauthorized ? "预授权邀请" : "需批准的邀请",
          i.contested && h("span", { class: "small bad" }, "被多台设备使用")),
        h("td", { class: "sub" }, `${new Date(i.expires * 1000).toLocaleString()} 过期`),
        h("td", { class: "row end" }, h("button", {
          class: "link danger-text",
          onclick: () => confirmDialog("作废邀请", "作废后，这个链接不能再用于加入。",
            () => api({ cmd: "revoke-invite", network: net.id, invite: i.id })),
        }, "作废")))))));
    }
  }

  parts.push(h("h2", {}, "退出"));
  parts.push(h("div", { class: "row" }, h("button", {
    class: "danger",
    onclick: () => confirmDialog("退出网络", `退出“${net.name}”？之后需要重新邀请才能加入。`,
      () => api({ cmd: "leave", network: net.id })),
  }, "退出网络")));
  return parts;
}

function editBroadcastPorts(net) {
  const ports = h("input", { type: "text", value: net.broadcast_ports.join(", "), placeholder: "例如 4445, 27015" });
  openDialog(
    h("h3", {}, "转发其他广播"),
    h("p", {}, "一些局域网游戏和软件用 UDP 广播发现彼此。填写它们使用的端口，多个端口用逗号分隔。"),
    h("label", {}, "UDP 端口", ports),
    errorLine(),
    buttons(cancelButton(), submit("保存", async () => {
      const list = ports.value.split(/[,，\s]+/).filter(Boolean).map((p) => {
        const n = Number(p);
        if (!Number.isInteger(n) || n < 1 || n > 65535) throw new Error(`端口 ${p} 无效`);
        return n;
      });
      await setPolicy(net, { broadcast_ports: list });
    })),
  );
}

// ── 本机 ──

function addForward() {
  const nets = status.networks.filter((n) => n.members.some((m) => !m.me && m.name));
  if (!nets.length) {
    openDialog(h("h3", {}, "端口转发"), h("p", {}, "需要先加入网络，并且网络中有其他设备。"),
      buttons(h("button", { type: "button", onclick: closeDialog }, "好")));
    return;
  }
  const network = select(nets.map((n) => [n.id, n.name]), nets[0].id);
  const device = h("select");
  const fillDevices = () => {
    const net = nets.find((n) => n.id === network.value);
    device.replaceChildren(...net.members.filter((m) => !m.me && m.name)
      .map((m) => h("option", { value: m.id }, memberName(m))));
  };
  network.addEventListener("change", fillDevices);
  fillDevices();
  const service = servicePicker({ protocol: "tcp", ports: "3389" }, { allowAll: false, allowPing: false });
  const local = h("input", { type: "text", inputmode: "numeric" });
  const suggest = () => {
    try {
      const s = service.read();
      const port = Number((s.ports || "").split(/[,-]/)[0]);
      local.value = s.service?.local || (port && port < 1024 ? port + 10000 : port) || "";
    } catch {
      local.value = "";
    }
  };
  service.kind.addEventListener("change", suggest);
  service.ports.addEventListener("input", suggest);
  suggest();
  openDialog(
    h("h3", {}, "添加端口转发"),
    h("p", { class: "sub" }, "把另一台设备上的服务映射到本机端口。不需要虚拟网卡，也不改动系统设置。"),
    nets.length > 1 && h("label", {}, "网络", network),
    h("label", {}, "设备", device),
    h("label", {}, "服务", service.el),
    h("label", {}, "本机端口", local),
    errorLine(),
    buttons(cancelButton(), submit("添加", async () => {
      const s = service.read();
      const port = Number((s.ports || "").split(",")[0]);
      if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("请填写单个端口");
      const l = Number(local.value);
      if (!Number.isInteger(l) || l < 1 || l > 65535) throw new Error("本机端口无效");
      await api({ cmd: "forward-add", network: network.value, device: device.value, port, local: l, bind: null });
      const address = `127.0.0.1:${l}`;
      const key = s.service?.key;
      const how = key === "rdp" ? `在“远程桌面连接”中输入 ${address}`
        : key === "web" ? `在浏览器中打开 http://${address}`
          : key === "ssh" ? `运行 ssh -p ${l} 用户名@127.0.0.1`
            : `连接 ${address}`;
      openDialog(
        h("h3", {}, "已添加"),
        h("p", {}, `${how}，即可访问“${device.selectedOptions[0].textContent}”的${s.service?.name || `端口 ${port}`}。`),
        h("p", { class: "mono" }, address),
        buttons(copyButton(address, "复制地址"), h("button", { type: "button", onclick: closeDialog }, "完成")),
      );
      return false;
    })),
  );
}

function forwardService(port) {
  const s = SERVICES.find((x) => x.protocol === "tcp" && x.ports === String(port));
  return s ? s.name : `端口 ${port}`;
}

function renderLocal() {
  const parts = [
    h("h1", {}, status.name),
    h("p", { class: "sub" }, `指纹 ${status.fingerprint} · 版本 ${status.version}`),
  ];

  parts.push(h("h2", {}, "端口转发"));
  if (!status.forwards.length) {
    parts.push(h("p", {}, "没有端口转发。可以把其他设备上的远程桌面、网页等服务映射到本机端口。"));
  } else {
    parts.push(h("table", {},
      h("thead", {}, h("tr", {}, h("th", {}, "本机地址"), h("th", {}, "转发到"), h("th", {}, "状态"), h("th", {}))),
      h("tbody", {}, status.forwards.map((f) => h("tr", {},
        h("td", { class: "mono" }, f.listen),
        h("td", {}, `${f.device} 的${forwardService(f.port)}`, h("span", { class: "small" }, `网络“${f.network}”`)),
        h("td", {}, f.error
          ? h("span", { class: "bad" }, f.error,
            f.error.includes("访问规则") && h("span", { class: "small" }, "请管理员在“访问控制”中放行"))
          : h("span", { class: "ok" }, "正常")),
        h("td", { class: "row end" }, h("button", {
          class: "link danger-text",
          onclick: () => confirmDialog("删除端口转发", `不再在 ${f.listen} 上转发？`,
            () => api({ cmd: "forward-remove", listen: f.listen })),
        }, "删除")),
      )))));
  }
  parts.push(h("div", { class: "row actions" }, h("button", { onclick: addForward }, "添加端口转发")));

  parts.push(...renderShare());
  parts.push(...renderAssist());
  return parts;
}

function renderShare() {
  const parts = [h("h2", {}, "共享本机所在的局域网")];
  if (!status.local.can_share) {
    parts.push(h("p", {}, "目前只有 Linux 设备能共享所在的局域网。本机仍可访问其他设备共享的局域网。"));
    return parts;
  }
  parts.push(h("p", { class: "sub" },
    "共享后，网络中的其他设备可以访问本机所在局域网中没有安装 OpenFarLink 的设备，例如打印机、摄像头。" +
    "需要管理员批准，本机是管理员时直接生效。"));
  const nets = status.networks.filter((n) => n.standing === "member");
  if (!nets.length) {
    parts.push(h("p", {}, "需要先加入网络。"));
    return parts;
  }
  parts.push(h("table", {}, h("tbody", {}, nets.map((n) => {
    const me = n.members.find((m) => m.me);
    return h("tr", {},
      h("td", {}, n.name),
      h("td", {}, n.shared_subnets.length
        ? n.shared_subnets.map((s) => h("div", {}, h("span", { class: "mono" }, s), " ", me ? subnetState(me, s) : ""))
        : h("span", { class: "sub" }, "未共享")),
      h("td", { class: "row end" }, h("button", { class: "secondary", onclick: () => shareDialog(n) }, "设置")));
  }))));
  return parts;
}

function shareDialog(net) {
  const candidates = [...new Set([...status.local.subnets, ...net.shared_subnets])];
  const boxes = candidates.map((s) => {
    const box = h("input", { type: "checkbox", checked: net.shared_subnets.includes(s) });
    return { s, box, el: h("label", { class: "check" }, box, h("span", { class: "mono" }, s)) };
  });
  const extra = h("input", { type: "text", placeholder: "其他网段，例如 192.168.2.0/24，可留空" });
  openDialog(
    h("h3", {}, `在“${net.name}”中共享局域网`),
    candidates.length
      ? h("p", {}, "本机所在的网段：")
      : h("p", { class: "sub" }, "没有检测到本机所在的局域网网段，可以手动填写。"),
    boxes.map((b) => b.el),
    h("label", {}, "其他网段", extra),
    h("p", { class: "sub" }, "本机会为其他设备转发到这些网段的连接，并做地址转换，不需要改动路由器。全部取消勾选即停止共享。"),
    errorLine(),
    buttons(cancelButton(), submit("保存", async () => {
      const list = boxes.filter((b) => b.box.checked).map((b) => b.s);
      list.push(...extra.value.split(/[,，\s]+/).filter(Boolean));
      await api({ cmd: "share", network: net.id, subnets: list });
    })),
  );
}

function bytes(n) {
  return n >= 1e9 ? `${(n / 1e9).toFixed(1)} GB` : `${(n / 1e6).toFixed(1)} MB`;
}

function renderAssist() {
  const a = status.assist;
  const parts = [h("h2", {}, "协助其他用户")];
  let state;
  if (!a.strangers_enabled) state = "已关闭";
  else if (a.paused) state = `暂停：${a.paused}`;
  else if (a.reachable === true) state = "进行中，本机能从公网访问";
  else if (a.reachable === false) state = "未进行，本机不能从公网访问";
  else state = "正在检测本机能否从公网访问";
  parts.push(h("p", {}, state));
  if (a.strangers_enabled && a.reachable) {
    const list = [
      ["协调连接", `${a.strangers} 台设备，本月 ${bytes(a.month_bytes)}`],
      ["转发", a.relay_strangers ? `${a.stranger_relays} 条通道，本月 ${bytes(a.relay_month_bytes)}` : "已关闭"],
    ];
    if (a.dht) list.push(["DHT", `路由表 ${a.dht[0]} 个节点，替他人保存 ${a.dht[1]} 条记录`]);
    parts.push(facts(list));
  }
  parts.push(h("p", { class: "sub" },
    "本机能从公网访问时，会帮助其他用户的设备互相找到对方，并在无法直连时转发加密的数据，本机看不到内容。"));

  const toggle = (key, on, title, text) => h("div", { class: "choice" + (on ? " active" : "") },
    h("div", {}, h("strong", {}, title), h("div", { class: "sub" }, text)),
    h("button", { class: on ? "secondary" : "", onclick: () => setSetting(key, on ? "off" : "on") }, on ? "关闭" : "开启"));
  parts.push(toggle("assist_strangers", a.strangers_enabled, "协助其他用户",
    "帮助其他 OpenFarLink 用户的设备建立连接。关闭后本机不再出现在公共节点名单中。"));
  if (a.strangers_enabled) {
    parts.push(toggle("relay_strangers", a.relay_strangers, "为其他用户转发",
      "对方无法直连时，经本机转发加密的数据。会占用本机的上传带宽。"));
    if (a.relay_strangers) {
      const limit = a.relay_monthly_mb ? `每月最多 ${bytes(a.relay_monthly_mb * 1e6)}` : "不限流量";
      parts.push(h("p", { class: "sub" }, `转发流量：${limit}。`,
        h("button", { class: "link", onclick: editRelayLimit }, "修改")));
    }
  }
  parts.push(toggle("relay_members", a.relay_members, "为自己网络中的设备转发",
    "同一网络中的其他设备无法直连时，可经本机中转。"));
  parts.push(h("p", { class: "sub" }, tauri && navigator.userAgent.includes("Windows")
    ? "修改这些设置时，Windows 会请求管理员确认。" : ""));
  return parts;
}

// 修改本机设置。Windows 上由界面请求管理员确认
async function setSetting(key, value) {
  try {
    if (tauri) await tauri.core.invoke("set_setting", { key, value });
    else await api({ cmd: "set", key, value });
    await refresh();
  } catch (e) {
    if (String(e.message || e) !== "已取消") alertError(e);
  }
}

function editRelayLimit() {
  const a = status.assist;
  const gb = h("input", { type: "text", inputmode: "numeric", value: a.relay_monthly_mb ? String(a.relay_monthly_mb / 1000) : "" });
  openDialog(
    h("h3", {}, "转发流量上限"),
    h("label", {}, "每月最多转发（GB），留空表示不限", gb),
    errorLine(),
    buttons(cancelButton(), submit("保存", async () => {
      const v = gb.value.trim();
      const n = v ? Number(v) : 0;
      if (!(n >= 0) || !Number.isFinite(n)) throw new Error("请填写数字");
      const mb = String(Math.round(n * 1000));
      if (tauri) await tauri.core.invoke("set_setting", { key: "relay_monthly_mb", value: mb });
      else await api({ cmd: "set", key: "relay_monthly_mb", value: mb });
    })),
  );
}

function render() {
  renderSidebar();
  renderBanner();
  const content = $("content");
  if (!status) {
    content.replaceChildren(h("div", { class: "empty" }, "正在连接后台服务……"));
    return;
  }
  if (view.page === "local") {
    content.replaceChildren(...renderLocal());
    return;
  }
  const net = status.networks.find((n) => n.id === view.net) || status.networks[0];
  if (!net) {
    content.replaceChildren(h("div", { class: "empty" },
      h("p", {}, "本机尚未加入任何网络。"),
      h("p", { class: "sub" }, "在第一台设备上创建网络，再从它邀请其他设备。")));
    return;
  }
  if (net.id !== view.net) view = { page: "network", net: net.id, tab: "devices", device: null };
  content.replaceChildren(...renderNetwork(net));
}

function alertError(e) {
  lastError = e.message || String(e);
  render();
}

// 定时刷新时，若正在页面中填写内容（例如访问检查），只更新侧栏，以免打断输入
async function refresh() {
  try {
    status = await api({ cmd: "status" });
    lastError = null;
  } catch (e) {
    status = null;
    lastError = e.message || String(e);
  }
  const active = document.activeElement;
  const busy = active && $("content").contains(active) && /^(INPUT|SELECT|TEXTAREA)$/.test(active.tagName);
  if (busy) {
    renderSidebar();
    renderBanner();
  } else {
    render();
  }
}

$("create").addEventListener("click", createNetwork);
$("join").addEventListener("click", joinNetwork);
refresh();
setInterval(() => { if (!dialog.open) refresh(); }, REFRESH_MS);

// ── 示例数据，仅在浏览器中预览时使用 ──

function demo(request) {
  if (!sample) sample = demoStatus();
  const net = sample.networks[0];
  const find = (key) => net.members.find((m) => m.id === key || m.name === key);
  const keyOf = (k) => (!k ? "" : k.startsWith("@") ? k : find(k).id);
  const nameOf = (k) => (!k ? "*" : k.startsWith("@") ? k : find(k).name);
  switch (request.cmd) {
    case "status":
      return { result: "status", ...structuredClone(sample) };
    case "access":
      if (request.base !== net.policy_version) {
        return { result: "error", message: "访问规则刚被其他管理员修改过，请查看最新的规则后重试" };
      }
      if (request.default_deny != null) net.default_deny = request.default_deny;
      if (request.rules) {
        net.rules = request.rules.map((r) => ({
          from: nameOf(r.from), to: nameOf(r.to), protocol: r.protocol || "any", ports: r.ports || "全部",
          from_key: keyOf(r.from), to_key: keyOf(r.to),
        }));
      }
      net.policy_version += 1;
      return { result: "done" };
    case "check": {
      if (!net.default_deny) return { result: "check", allowed: true, reason: "网络设为全部互通，设备之间可以互相访问" };
      const [f, t] = [find(request.from), find(request.to)];
      const sel = (k, m) => !k || k === m.id || k === `@${m.owner}`;
      const i = net.rules.findIndex((r) => sel(r.from_key, f) && sel(r.to_key, t)
        && (r.protocol === "any" || r.protocol === request.protocol)
        && (request.protocol === "icmp" || r.ports === "全部" || r.ports.split(",").includes(String(request.port))));
      return i < 0
        ? { result: "check", allowed: false, reason: "网络设为按需开放，没有规则放行这项访问" }
        : { result: "check", allowed: true, reason: `第 ${i + 1} 条规则放行` };
    }
    case "update": {
      const m = find(request.device);
      if (request.name) m.name = request.name;
      if (request.owner != null) m.owner = request.owner;
      if (request.subnets) m.subnets = request.subnets;
      return { result: "done" };
    }
    case "policy":
      if (request.broadcast != null) net.broadcast = request.broadcast;
      if (request.broadcast_ports) net.broadcast_ports = request.broadcast_ports;
      return { result: "done" };
    case "share":
      net.shared_subnets = request.subnets;
      net.members[0].subnets = request.subnets;
      net.members[0].offered_subnets = request.subnets;
      return { result: "done" };
    case "set": {
      const a = sample.assist;
      const on = request.value === "on";
      if (request.key === "assist_strangers") a.strangers_enabled = on;
      if (request.key === "relay_strangers") a.relay_strangers = on;
      if (request.key === "relay_members") a.relay_members = on;
      if (request.key === "relay_monthly_mb") a.relay_monthly_mb = Number(request.value);
      return { result: "done" };
    }
    case "forward-add":
      sample.forwards.push({
        listen: `127.0.0.1:${request.local}`, network: net.name, device: find(request.device).name,
        port: request.port, error: null,
      });
      return { result: "done" };
    case "forward-remove":
      sample.forwards = sample.forwards.filter((f) => f.listen !== request.listen);
      return { result: "done" };
    default:
      return { result: "error", message: "预览模式不能执行此操作" };
  }
}

function demoStatus() {
  const member = (name, ip, extra) => ({
    id: Math.random().toString(16).slice(2).padEnd(64, "0"), name, owner: "", fingerprint: "1a2b-3c4d-5e6f-7a8b",
    ipv4: ip, ipv6: "", dns_name: `${name}.home.ofl.internal`, subnets: [], inactive_subnets: [], offered_subnets: [],
    admin: false, me: false, standing: "member", expires: 0, path: null, rtt_ms: null, reason: null, ...extra,
  });
  const members = [
    member("办公室电脑", "10.60.56.2", { me: true, admin: true, owner: "我" }),
    member("nas", "10.60.56.3", {
      path: "直连 203.0.113.7:41641", rtt_ms: 8.4, subnets: ["192.168.1.0/24"], offered_subnets: ["192.168.1.0/24", "192.168.5.0/24"],
    }),
    member("笔记本", "10.60.56.4", { owner: "小王", path: "经节点 3f2a 转发", rtt_ms: 46.2 }),
    member("旧电脑", "10.60.56.5", { owner: "小王", reason: "对方离线" }),
  ];
  return {
    version: "0.1.0", device: "", name: "办公室电脑", fingerprint: "9f3e-21aa-07c4-b6d0",
    joins: [], nodes: [], notices: [],
    local: { subnets: ["192.168.31.0/24"], can_share: true, subnet_routing: false },
    forwards: [{ listen: "127.0.0.1:13389", network: "家里", device: "nas", port: 3389, error: null }],
    assist: {
      notice_needed: false, strangers_enabled: true, reachable: true, paused: null, strangers: 3, month_bytes: 2.1e6,
      relay_strangers: true, stranger_relays: 1, relay_month_bytes: 3.4e8, dht: [12, 40], relay_members: true,
      relay_monthly_mb: 0,
    },
    networks: [{
      id: "demo", name: "家里", range: "10.60.56.0/24", admin: true, standing: "member", interface: "ofl-demo",
      domain: "home.ofl.internal", invites: [], nodes: [], relay: "any", own_nodes_only: false,
      default_deny: true, broadcast: false, broadcast_ports: [], policy_version: 3, shared_subnets: [],
      rules: [
        { from: "@小王", to: "nas", protocol: "tcp", ports: "445", from_key: "@小王", to_key: members[1].id },
        { from: "*", to: "*", protocol: "icmp", ports: "全部", from_key: "", to_key: "" },
      ],
      requests: [{ device: "x", name: "新笔记本", fingerprint: "77aa-1234-beef-0001" }],
      members,
    }],
  };
}

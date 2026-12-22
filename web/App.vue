<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted, watch } from "vue";
import {
  Activity,
  Server,
  Users,
  Network,
  ShieldCheck,
  ChartNoAxesCombined,
  Settings2,
  ArrowUpRight,
  RefreshCw,
  LogOut,
  Plus,
  KeyRound,
  ScrollText,
  Copy,
  Route,
  Trash2,
  Box,
  CloudDownload,
  ChevronRight,
  Clock3,
  CircleCheck,
  AlertTriangle,
  Menu,
  X,
  Layers3,
  Radio,
} from "@lucide/vue";
import {
  DialogRoot,
  DialogContent,
  DialogOverlay,
  DialogPortal,
  DialogTitle,
  DialogDescription,
} from "reka-ui";
import {
  startRegistration,
  startAuthentication,
} from "@simplewebauthn/browser";
type Row = Record<string, any>;
const upload = ref<HTMLInputElement>();
const tabs = [
  "概览",
  "节点",
  "实例",
  "用户与订阅",
  "路由与 DNS",
  "证书",
  "流量统计",
  "版本与审计",
  "系统设置",
];
const icons = [
  Activity,
  Network,
  Server,
  Users,
  Route,
  ShieldCheck,
  ChartNoAxesCombined,
  ScrollText,
  Settings2,
];
const page = ref(0),
  showNav = ref(false),
  signed = ref(false),
  connected = ref(false),
  busy = ref(false);
const error = ref(""),
  notice = ref(""),
  password = ref(""),
  newPassword = ref(""),
  otp = ref(""),
  secret = ref(""),
  passphrase = ref("");
const state = ref<Row>({ Nodes: {}, Usage: {}, Alerts: [], Versions: {} });
const doc = ref<Row>({
  Spec: { Nodes: [], Instances: [], Users: [], Certificates: [] },
});
const spec = computed(() => doc.value.Spec),
  audit = ref<Row[]>([]),
  history = ref<Row[]>([]),
  modal = ref(""),
  draft = ref<Row>({}),
  idx = ref(-1),
  kind = ref(""),
  raw = ref(""),
  dns = ref("");
const samples = ref<number[]>([]),
  last = ref<number>(),
  connectedNodes = computed(
    () => Object.values<Row>(state.value.Nodes).filter((n) => online(n)).length,
  );
const subscriptionRouting = ref("cn"),
  subscriptionAds = ref(false);
const subscriptionFormats = [
  { format: "sing-box", label: "sing-box 1.14+ · 完整配置", routed: true },
  { format: "clash", label: "Clash / Mihomo · 完整配置", routed: true },
  { format: "base64", label: "Shadowrocket / 通用 · 节点订阅", routed: false },
  { format: "shadowrocket", label: "Shadowrocket · 分流配置", routed: true },
  { format: "raw", label: "原始节点 URI", routed: false },
];
const running = computed(() =>
  Object.values<Row>(state.value.Nodes)
    .filter((n) => online(n))
    .reduce((a, n) => a + Object.keys(n.Running || {}).length, 0),
);
const total = computed(() =>
  Object.entries<number>(state.value.Usage).reduce(
    (v, [k, n]) => (k.startsWith("@") ? v + n : v),
    0,
  ),
);
const bytes = (n = 0) =>
  n < 1024
    ? n + " B"
    : n < 1048576
      ? (n / 1024).toFixed(1) + " KB"
      : n < 1073741824
        ? (n / 1048576).toFixed(1) + " MB"
        : (n / 1073741824).toFixed(2) + " GB";
const when = (v: number) =>
  v ? new Date(v * 1000).toLocaleString("zh-CN", { hour12: false }) : "—";
const online = (n?: Row) => n && state.value.Time - n.Seen < 20;
const stat = (i: Row) =>
  online(state.value.Nodes[i.Node]) &&
  state.value.Nodes[i.Node]?.Running?.[i.Name]?.startsWith("running");
const chart = computed(() =>
  samples.value
    .map((v, j) =>
      [
        800 - ((59 - j) * 800) / 59,
        142 - (v / Math.max(...samples.value, 1)) * 136,
      ].join(","),
    )
    .join(" "),
);
const metrics = computed(
  () =>
    [
      ["在线节点", connectedNodes.value, spec.value.Nodes.length, Network],
      ["运行实例", running.value, spec.value.Instances.length, Server],
      ["用户总数", spec.value.Users.length, null, Users],
      ["累计流量", bytes(total.value), null, ChartNoAxesCombined],
    ] as const,
);
const protocols = computed(() =>
  draft.value.Core === "xray"
    ? ["vless", "vmess", "trojan", "socks5", "reality", "xhttp"]
    : [
        "vless",
        "vmess",
        "trojan",
        "socks5",
        "reality",
        "anytls",
        "hysteria2",
        "tuic",
        "naive",
      ],
);
let stream: EventSource | undefined;
const keys = ref<string[]>([]);
watch(modal, (value) => {
  if (!value) {
    draft.value = {};
    raw.value = dns.value = "";
  }
});
function clearSession() {
  stream?.close();
  stream = undefined;
  signed.value = connected.value = showNav.value = false;
  modal.value = secret.value = password.value = newPassword.value = "";
  otp.value = passphrase.value = raw.value = dns.value = notice.value = "";
  draft.value = {};
  doc.value = {
    Spec: { Nodes: [], Instances: [], Users: [], Certificates: [] },
  };
  state.value = { Nodes: {}, Usage: {}, Alerts: [], Versions: {} };
  history.value = [];
  audit.value = [];
  keys.value = [];
  samples.value = [];
  last.value = undefined;
  page.value = 0;
}
function ok(msg: string) {
  notice.value = msg;
  setTimeout(() => (notice.value = ""), 3500);
}
async function request(path: string, body?: any, blob = false) {
  const r = await fetch(
    path,
    body === undefined
      ? {}
      : {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        },
  );
  if (!r.ok) {
    if (r.status === 401 && path.startsWith("/api/")) clearSession();
    throw new Error(await r.text());
  }
  return blob ? r.blob() : r.json();
}
async function run(f: () => Promise<any>) {
  if (busy.value) return;
  busy.value = true;
  error.value = "";
  try {
    await f();
  } catch (e) {
    error.value = (e as Error).message;
  } finally {
    busy.value = false;
  }
}
function sample(s: Row) {
  state.value = s;
  const n = total.value;
  samples.value = [
    ...samples.value.slice(-59),
    Math.max(0, n - (last.value ?? n)),
  ];
  last.value = n;
}
async function load() {
  const [d, s, h, a, k] = await Promise.all(
    ["config", "status", "history", "audit", "keys"].map((p) =>
      request("/api/" + p),
    ),
  );
  doc.value = d;
  state.value = s;
  history.value = h;
  audit.value = a;
  keys.value = k;
}
async function enter() {
  await load();
  signed.value = true;
  password.value = "";
  otp.value = newPassword.value = secret.value = "";
  error.value = "";
  modal.value = "";
  stream?.close();
  stream = new EventSource("/api/events");
  stream.onmessage = (e) => {
    connected.value = true;
    sample(JSON.parse(e.data));
  };
  stream.onerror = () => {
    connected.value = false;
    request("/api/status").catch(() => {});
  };
}
function verification() {
  return { Password: password.value, Code: otp.value };
}
async function auth(op: string, key?: string) {
  if (op === "logout") {
    try {
      await request("/auth/logout", {});
    } finally {
      clearSession();
    }
    return;
  }
  const res = await request("/auth/" + op, {
    ...verification(),
    NewPassword: op === "password" ? newPassword.value : undefined,
    Key: key,
  });
  if (op === "totp") {
    secret.value = res.Secret;
    return;
  }
  await enter();
  if (op === "sessions") ok("其他浏览器会话已结束");
  if (op === "key-remove") ok("通行密钥已撤销");
}
function removeKey(key: string) {
  if (confirm("确认撤销这枚通行密钥并结束其他会话？"))
    run(() => auth("key-remove", key));
}
async function passkey(reg = false) {
  const p = "/auth/key-" + (reg ? "register" : "login");
  const { publicKey } = await request(p + "-begin", reg ? verification() : {});
  password.value = otp.value = "";
  const response = reg
    ? await startRegistration({ optionsJSON: publicKey })
    : await startAuthentication({ optionsJSON: publicKey });
  await request(p + "-finish", response);
  await enter();
  ok("通行密钥验证完成");
}
onMounted(() => enter().catch(() => {}));
onUnmounted(() => stream?.close());
function go(p: number) {
  page.value = p;
  showNav.value = false;
  error.value = "";
}
async function op(action: string, data: Row = {}) {
  await request("/api/" + action, { Base: doc.value.Revision, ...data });
  modal.value = "";
  await load();
  ok("操作已完成");
}
function edit(k: string, j = -1) {
  kind.value = k;
  idx.value = j;
  error.value = "";
  const templates: Row = {
    Nodes: { Name: "" },
    Instances: {
      Node: "local",
      Name: "",
      Core: "xray",
      Protocol: "vless",
      Listen: "127.0.0.1",
      Host: "127.0.0.1",
      Port: 10808,
      Enabled: true,
      Cert: "",
      Path: "/",
      Target: "",
      Rules: [],
      DNS: [],
    },
    Users: { Name: "", Enabled: true, Instances: [], Quota: 0, Expires: 0 },
    Certificates: { Name: "", Domain: "", Automatic: false, PEM: "", Key: "" },
  };
  draft.value = structuredClone(
    JSON.parse(JSON.stringify(j < 0 ? templates[k] : spec.value[k][j])),
  );
  if (k === "Instances") {
    draft.value.Rules ??= [];
    dns.value = (draft.value.DNS || []).join(",");
  }
  if (k === "Users") draft.value.Instances ??= [];
  modal.value = "edit";
}
async function change(del = false) {
  const s = JSON.parse(JSON.stringify(spec.value));
  const list = s[kind.value],
    j = idx.value;
  if (del) {
    if (!confirm("确认移除选中项并应用配置？")) return;
    if (kind.value === "Instances")
      for (const u of s.Users)
        u.Instances = u.Instances?.filter((n: string) => n !== list[j].Name);
    list.splice(j, 1);
  } else {
    const row = kind.value === "Nodes" ? draft.value.Name : draft.value;
    if (kind.value === "Instances") {
      row.DNS = dns.value
        .split(",")
        .map((v: string) => v.trim())
        .filter(Boolean);
      if (["reality", "xhttp"].includes(row.Protocol)) row.Cert = "";
    }
    if (j === -1) list.push(row);
    else list[j] = row;
  }
  await op("apply", { Spec: s });
}
function sub(u: Row) {
  return (doc.value.Origin || location.origin) + "/s/" + u.Token;
}
function subscriptionLink(u: Row, format: string, routed: boolean) {
  const query = new URLSearchParams({ format });
  if (routed) {
    query.set("routing", subscriptionRouting.value);
    if (subscriptionAds.value) query.set("ads", "1");
  }
  return sub(u) + "?" + query.toString();
}
function copy(value: string) {
  navigator.clipboard
    .writeText(value)
    .then(() => ok("已复制"))
    .catch(() => (error.value = "复制失败，请手动选择文本"));
}
async function saveBackup() {
  const blob = await request(
    "/api/backup",
    { Password: passphrase.value },
    true,
  );
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "agent-" + Date.now() + ".age";
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  passphrase.value = "";
}
function restore(e: Event) {
  const el = e.target as HTMLInputElement;
  const f = el.files?.[0];
  if (
    !f ||
    !confirm(
      "确认替换配置和流量记录？已有配置时保留当前用户凭据，无法匹配的用户将重置凭据并停用。空库恢复会启用备份中的原凭据。",
    )
  )
    return;
  const reader = new FileReader();
  reader.onload = () =>
    run(async () => {
      try {
        await op("restore", {
          File: String(reader.result).split(",")[1],
          Password: passphrase.value,
        });
      } finally {
        passphrase.value = "";
      }
    });
  reader.readAsDataURL(f);
  el.value = "";
}
const confirmOp = (msg: string, name: string, d: Row = {}) => {
  if (confirm(msg)) run(() => op(name, d));
};
const expires = computed({
  get: () =>
    draft.value.Expires
      ? new Date(draft.value.Expires * 1000).toISOString().slice(0, 10)
      : "",
  set: (v) =>
    (draft.value.Expires = v ? Date.parse(v + "T23:59:59Z") / 1000 : 0),
});
</script>
<template>
  <div v-if="!signed" class="login">
    <form @submit.prevent="run(() => auth('login'))" class="loginbox">
      <div class="brand">
        <span class="mark"><Layers3 /></span>Agent Next
      </div>
      <h1>登录控制台</h1>
      <p>使用管理员凭据管理节点、实例与访问权限。</p>
      <label
        >管理员密码<input
          type="password"
          autocomplete="current-password"
          v-model="password"
          required
          placeholder="输入密码"
      /></label>
      <label
        >动态验证码 <small>启用两步验证后填写</small
        ><input
          v-model="otp"
          inputmode="numeric"
          autocomplete="one-time-code"
          placeholder="6 位验证码"
      /></label>
      <p class="err" v-if="error">{{ error }}</p>
      <button class="primary" :disabled="busy">登录 <ArrowUpRight /></button>
      <button type="button" @click="run(() => passkey())">
        <KeyRound />使用通行密钥
      </button>
    </form>
  </div>
  <div v-else class="shell">
    <aside :class="{ open: showNav }">
      <div class="brand">
        <span class="mark"><Layers3 /></span>Agent Next
        <button class="mob" @click="showNav = false"><X /></button>
      </div>
      <div class="caption">工作空间</div>
      <template v-for="(tab, j) in tabs" :key="tab">
        <div v-if="j === 6" class="caption">运维</div>
        <button :class="{ active: j === page }" @click="go(j)">
          <component :is="icons[j]" />{{ tab }}
          <ChevronRight v-if="j === page" class="ml-auto" />
        </button>
      </template>
      <div class="bottom">
        <div class="avatar">A</div>
        <div><b>管理员</b><small>Administrator</small></div>
        <button title="退出" @click="run(() => auth('logout'))">
          <LogOut />
        </button>
      </div>
    </aside>
    <main>
      <header>
        <button class="mob" @click="showNav = true"><Menu /></button
        ><span>控制台</span><ChevronRight /><b>{{ tabs[page] }}</b>
        <div class="grow"></div>
        <span class="badge" :class="{ dim: !connected }"
          ><i />{{ connected ? "实时连接" : "连接中" }}</span
        ><button title="刷新" @click="run(load)"><RefreshCw /></button>
      </header>
      <div class="content">
        <div class="heading">
          <div>
            <small class="mono">AGENT NEXT / REV. {{ doc.Revision }}</small>
            <h1>{{ page === 0 ? "运行概览" : tabs[page] }}</h1>
          </div>
          <button
            v-if="page < 4 || page === 5"
            class="primary"
            @click="
              edit(
                page === 1
                  ? 'Nodes'
                  : page === 3
                    ? 'Users'
                    : page === 5
                      ? 'Certificates'
                      : 'Instances',
              )
            "
          >
            <Plus />添加{{
              page === 1
                ? "节点"
                : page === 3
                  ? "用户"
                  : page === 5
                    ? "证书"
                    : "实例"
            }}
          </button>
          <button
            v-if="page === 7"
            @click="
              raw = JSON.stringify(spec, null, 2);
              modal = 'json';
            "
          >
            编辑 JSON
          </button>
        </div>
        <p v-if="error && !modal" class="err">{{ error }}</p>
        <p v-if="state.Revision !== doc.Revision" class="err">
          配置已有更新，请刷新页面。
        </p>
        <div v-for="a in state.Alerts" class="alert">
          <AlertTriangle />{{ a }}
        </div>
        <template v-if="page === 0 || page === 6">
          <div class="numbers">
            <section v-for="m in metrics">
              <div class="flex items-center justify-between">
                <span>{{ m[0] }}</span><component :is="m[3]" />
              </div>
              <strong>{{ m[1] }}</strong><span v-if="m[2] !== null">
                / {{ m[2] }}</span
              >
            </section>
          </div>
          <div class="graphs">
            <section class="plot">
              <h2>实时流量 <small class="ml-auto">每 3 秒采样</small></h2>
              <div class="rate">
                {{ bytes(samples.at(-1)) }} <small>/ 3 s</small>
              </div>
              <svg
                viewBox="0 0 800 150"
                preserveAspectRatio="none"
                class="graph"
                role="img"
                aria-label="近三分钟流量变化"
              >
                <defs>
                  <linearGradient id="green" x1="0" x2="0" y1="0" y2="1">
                    <stop stop-color="#00af88" stop-opacity=".22" />
                    <stop offset="1" stop-color="#00af88" stop-opacity=".02" />
                  </linearGradient>
                </defs>
                <path
                  v-for="y in [4, 50, 96, 142]"
                  :d="'M0 ' + y + 'H800'"
                  stroke="#e3e9ee"
                  stroke-dasharray="5 4"
                />
                <polygon
                  :points="chart + ' 800,142 0,142'"
                  fill="url(#green)"
                />
                <polyline
                  :points="chart"
                  fill="none"
                  stroke="#009679"
                  stroke-width="2.5"
                  vector-effect="non-scaling-stroke"
                />
              </svg>
              <div class="flex justify-between">
                <small>3 分钟前</small><small>2 分钟前</small
                ><small>1 分钟前</small><small>现在</small>
              </div>
            </section>
            <section>
              <h2>
                本机核心
                <button class="link ml-auto" @click="go(8)">
                  管理 <ChevronRight />
                </button>
              </h2>
              <div class="line" v-for="k in ['xray', 'sing-box']">
                <span class="chip"><Box /></span>
                <div>
                  <b>{{ k === "xray" ? "Xray-core" : k }}</b><small>{{
                    state.Versions[k] || "未安装"
                  }}</small>
                </div>
                <span v-if="state.Versions[k]" class="badge ml-auto"
                  >已安装</span
                ><button
                  v-else
                  class="ml-auto"
                  :disabled="busy"
                  @click="run(() => op('install', { Core: k }))"
                >
                  安装
                </button>
              </div>
              <div class="foot">
                <CircleCheck />{{
                  state.Alerts.length
                    ? state.Alerts.length + " 项需要关注"
                    : "没有活动告警"
                }}
              </div>
            </section>
          </div>
        </template>
        <section v-if="page === 0 || page === 1">
          <h2>
            节点状态<button
              v-if="page === 0"
              class="link ml-auto"
              @click="go(1)"
            >
              全部节点 <ChevronRight />
            </button>
          </h2>
          <div class="scroll">
            <table>
              <thead>
                <tr>
                  <th>节点名称</th>
                  <th>连接</th>
                  <th>运行实例</th>
                  <th>CPU</th>
                  <th>内存</th>
                  <th>最近上报</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="(n, j) in spec.Nodes">
                  <td>
                    <b>{{ n }}</b>
                  </td>
                  <td>
                    <span
                      class="badge"
                      :class="{ dim: !online(state.Nodes[n]) }"
                      ><i />{{ online(state.Nodes[n]) ? "在线" : "离线" }}</span
                    >
                  </td>
                  <td>
                    {{ Object.keys(state.Nodes[n]?.Running || {}).length }}
                  </td>
                  <td>
                    {{
                      online(state.Nodes[n]) ? state.Nodes[n].CPU + "%" : "—"
                    }}
                  </td>
                  <td>
                    {{
                      online(state.Nodes[n])
                        ? bytes(state.Nodes[n].Memory)
                        : "—"
                    }}
                  </td>
                  <td>{{ when(state.Nodes[n]?.Seen) }}</td>
                  <td>
                    <button
                      v-if="n !== 'local'"
                      @click="
                        kind = 'Nodes';
                        idx = Number(j);
                        run(() => change(true));
                      "
                    >
                      移除
                    </button>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
          <p v-if="page === 1">
            添加远端节点后，使用 CLI 签发同名身份并启动节点进程。
          </p>
        </section>
        <section v-if="[2, 4, 6].includes(page)">
          <h2>服务实例</h2>
          <div v-if="!spec.Instances.length" class="empty">
            <Server />尚未创建实例<button @click="edit('Instances')">
              添加实例
            </button>
          </div>
          <div v-for="(i, j) in spec.Instances" class="line">
            <span class="chip"><Radio /></span>
            <div>
              <b>{{ i.Name }}</b><small
                >{{ i.Node }} · {{ i.Core }} / {{ i.Protocol }} ·
                {{ i.Listen }}:{{ i.Port }}</small
              >
            </div>
            <span class="ml-auto">{{
              page === 4
                ? (i.Rules?.length || 0) + " 条规则"
                : bytes(state.Usage["@" + i.Name])
            }}</span>
            <span class="badge" :class="{ dim: !stat(i) }">{{
              stat(i) ? "运行中" : i.Enabled ? "待启动" : "已停用"
            }}</span>
            <button @click="edit('Instances', Number(j))">编辑</button>
          </div>
          <p>实例启用并分配有效用户后才会启动。</p>
          <p v-if="page === 4">
            此处设置服务器出口规则。客户端国内外分流请到「用户与订阅」复制完整配置链接。
          </p>
        </section>
        <section v-if="page === 3 || page === 6">
          <h2>用户与流量</h2>
          <div class="empty" v-if="!spec.Users.length"><Users />暂无用户</div>
          <div class="line" v-for="(u, j) in spec.Users">
            <div class="avatar">{{ u.Name[0].toUpperCase() }}</div>
            <div>
              <b>{{ u.Name }}</b><small
                >{{ u.Instances?.join(" · ") || "未分配" }} ·
                {{ u.Expires ? when(u.Expires) : "长期有效" }}</small
              >
            </div>
            <span class="ml-auto"
              >{{ bytes(state.Usage[u.ID]) }} /
              {{ u.Quota ? bytes(u.Quota) : "不限" }}</span
            ><button
              @click="
                draft = { ...u };
                modal = 'sub';
              "
            >
              订阅</button
            ><button @click="edit('Users', Number(j))">编辑</button>
          </div>
        </section>
        <section v-if="page === 5">
          <h2>
            证书列表<button class="ml-auto" @click="run(() => op('renew'))">
              检查续签
            </button>
          </h2>
          <div class="empty" v-if="!spec.Certificates.length">
            <ShieldCheck />尚未添加证书
          </div>
          <div v-for="(c, j) in spec.Certificates" class="line">
            <b>{{ c.Name }}</b>{{ c.Domain
            }}<small>{{ c.Automatic ? "ACME" : "手动导入" }}</small
            ><button class="ml-auto" @click="edit('Certificates', Number(j))">
              编辑
            </button>
          </div>
        </section>
        <div v-if="page === 7" class="pair">
          <section v-for="(rows, j) in [history, audit]">
            <h2>{{ j ? "审计记录" : "配置历史" }}</h2>
            <div v-if="!rows.length" class="empty"><Clock3 />暂无记录</div>
            <div v-for="v in rows" class="line">
              <div>
                <b>{{ j ? "" : "#" + v.ID + " " }}{{ v.Action }}</b
                ><small>{{ when(v.At) }} · {{ v.Actor }}</small>
              </div>
              <button
                class="ml-auto"
                v-if="!j && v.ID !== doc.Revision"
                @click="
                  confirmOp(
                    '确认回滚配置？将保留现有用户凭据及停用状态，无法匹配的用户将重置凭据并停用。',
                    'rollback',
                    { ID: v.ID },
                  )
                "
              >
                回滚
              </button>
            </div>
          </section>
        </div>
        <div v-if="page === 8" class="pair">
          <section>
            <h2>账户安全</h2>
            <p>
              操作前请填写当前密码。已启用 TOTP 时还需填写未使用的动态验证码。
            </p>
            <label>当前密码<input type="password" v-model="password" /></label>
            <label
              >动态验证码<input v-model="otp" autocomplete="one-time-code"
            /></label>
            <label
              >新密码<input
                type="password"
                autocomplete="new-password"
                v-model="newPassword"
            /></label>
            <div class="actions">
              <button @click="run(() => auth('password'))">更新密码</button
              ><button @click="run(() => passkey(true))">绑定通行密钥</button>
            </div>
            <p v-if="secret">验证器密钥 {{ secret }}</p>
            <div v-for="key in keys" :key="key" class="line">
              <span>通行密钥 · {{ key.slice(0, 12) }}…</span>
              <button class="danger ml-auto" @click="removeKey(key)">
                撤销密钥
              </button>
            </div>
            <div class="actions">
              <button @click="run(() => auth(secret ? 'confirm' : 'totp'))">
                {{ secret ? "确认绑定" : "设置 TOTP" }}</button><button
                @click="run(() => auth('disable'))"
              >
                关闭 TOTP
              </button>
              <button @click="run(() => auth('sessions'))">结束其他会话</button>
            </div>
          </section>
          <div class="stack">
            <section>
              <h2>核心管理</h2>
              <div class="line" v-for="k in ['xray', 'sing-box']">
                <b>{{ k }}</b>{{ state.Versions[k] || "未安装"
                }}<button
                  class="ml-auto"
                  :disabled="busy"
                  @click="
                    confirmOp('确认下载并安装固定版本？', 'install', {
                      Core: k,
                    })
                  "
                >
                  <CloudDownload />安装固定版本
                </button>
              </div>
              <button
                class="mt-4"
                @click="confirmOp('确认重启所有本机实例？', 'restart')"
              >
                重启本机实例
              </button>
            </section>
            <section>
              <h2>加密备份</h2>
              <p>包含服务配置、私钥和用量。管理员账户与节点身份需单独保管。</p>
              <label
                >备份口令<input
                  type="password"
                  v-model="passphrase"
                  placeholder="至少 12 位"
              /></label>
              <div class="actions">
                <button @click="run(saveBackup)">下载备份</button
                ><button @click="upload?.click()">恢复备份</button
                ><input
                  type="file"
                  ref="upload"
                  accept=".age"
                  hidden
                  @change="restore"
                />
              </div>
            </section>
          </div>
        </div>
      </div>
    </main>
    <DialogRoot
      :open="!!modal"
      @update:open="
        (v) => {
          if (!v) modal = '';
        }
      "
    >
      <DialogPortal
        ><DialogOverlay class="overlay" /><DialogContent class="dialog">
          <DialogTitle class="flex items-center"
            >{{
              modal === "sub"
                ? "订阅 · " + draft.Name
                : modal === "json"
                  ? "完整配置"
                  : (idx === -1 ? "添加" : "编辑") +
                    (
                      {
                        Nodes: "节点",
                        Users: "用户",
                        Instances: "实例",
                        Certificates: "证书",
                      } as Row
                    )[kind]
            }}<button class="ml-auto" @click="modal = ''"><X /></button
          ></DialogTitle>
          <DialogDescription class="sr-only">{{
            modal === "sub"
              ? "选择客户端后复制链接，在客户端导入后生效。"
              : "提交前请核对配置，变更会立即应用。"
          }}</DialogDescription>
          <form v-if="modal === 'edit'" @submit.prevent="run(() => change())">
            <label
              >名称<input
                required
                v-model="draft.Name"
                pattern="[A-Za-z0-9][A-Za-z0-9._\-]{0,62}"
                :disabled="idx >= 0 && kind !== 'Users'"
                placeholder="使用英文、数字、点、短横线或下划线"
            /></label>
            <template v-if="kind === 'Instances'">
              <div class="pair">
                <label
                  >节点<select v-model="draft.Node">
                    <option v-for="n in spec.Nodes">{{ n }}</option>
                  </select></label
                >
                <label
                  >核心<select
                    v-model="draft.Core"
                    @change="draft.Protocol = 'vless'"
                  >
                    <option>xray</option>
                    <option>sing-box</option>
                  </select></label
                >
                <label
                  >协议<select v-model="draft.Protocol">
                    <option v-for="p in protocols">{{ p }}</option>
                  </select></label
                >
                <label
                  >监听端口<input
                    required
                    type="number"
                    min="1"
                    max="65535"
                    v-model.number="draft.Port"
                /></label>
                <label>监听 IP<input required v-model="draft.Listen" /></label>
                <label
                  >订阅地址（主机名或 IP）<input required v-model="draft.Host"
                /></label>
              </div>
              <template v-if="['reality', 'xhttp'].includes(draft.Protocol)">
                <label>目标域名<input required v-model="draft.Target" /></label
                ><label v-if="draft.Protocol === 'xhttp'"
                  >路径<input v-model="draft.Path" /></label
              ></template>
              <label v-else-if="draft.Protocol !== 'socks5'"
                >TLS 证书<select v-model="draft.Cert">
                  <option value="">无 · 仅限本地且协议允许</option>
                  <option v-for="c in spec.Certificates">{{ c.Name }}</option>
                </select></label
              >
              <label
                >DNS 地址<input
                  v-model="dns"
                  placeholder="用逗号分隔，留空使用系统默认值"
              /></label>
              <h3>
                路由规则
                <button
                  type="button"
                  class="ml-auto"
                  @click="draft.Rules.push({ Domain: '', Action: 'block' })"
                >
                  <Plus />规则
                </button>
              </h3>
              <div v-for="(r, j) in draft.Rules" class="rule">
                <div class="flex gap-2">
                  <input
                    v-model="r.Domain"
                    placeholder="域名后缀"
                    required
                  /><select v-model="r.Action">
                    <option>block</option>
                    <option>direct</option>
                    <option>socks5</option></select
                  ><button type="button" @click="draft.Rules.splice(j, 1)">
                    <Trash2 />
                  </button>
                </div>
                <div v-if="r.Action === 'socks5'" class="pair">
                  <input
                    required
                    v-model="r.Server"
                    placeholder="出口主机"
                  /><input
                    type="number"
                    v-model.number="r.Port"
                    placeholder="出口端口"
                  /><input v-model="r.Username" placeholder="用户名" /><input
                    type="password"
                    v-model="r.Password"
                    placeholder="密码"
                  />
                </div></div
            ></template>
            <template v-if="kind === 'Users'">
              <div class="pair">
                <label
                  >到期日（UTC）<input type="date" v-model="expires" /></label
                ><label
                  >额度（字节，0 不限）<input
                    type="number"
                    min="0"
                    v-model.number="draft.Quota"
                /></label>
              </div>
              <h3>分配实例</h3>
              <p v-if="!spec.Instances.length">可在创建实例后分配。</p>
              <label class="check" v-for="i in spec.Instances"
                ><input
                  type="checkbox"
                  v-model="draft.Instances"
                  :value="i.Name"
                />{{ i.Name }} · {{ i.Protocol }}</label
              >
            </template>
            <template v-if="kind === 'Certificates'">
              <label>证书域名<input required v-model="draft.Domain" /></label>
              <label class="check"
                ><input
                  type="checkbox"
                  v-model="draft.Automatic"
                />自动签发与续签（需要 ACME 环境配置）</label
              >
              <template v-if="!draft.Automatic"
                ><label
                  >证书链 PEM<textarea
                    required
                    v-model="draft.PEM"
                  ></textarea></label
                ><label
                  >私钥 PEM<textarea
                    required
                    v-model="draft.Key"
                  ></textarea></label
              ></template>
            </template>
            <label class="check" v-if="['Users', 'Instances'].includes(kind)"
              ><input type="checkbox" v-model="draft.Enabled" />启用</label
            >
            <div class="actions">
              <button
                type="button"
                class="danger"
                v-if="idx >= 0"
                @click="run(() => change(true))"
              >
                删除
              </button>
              <button type="button" class="ml-auto" @click="modal = ''">
                取消</button
              ><button class="primary" :disabled="busy">保存并应用</button>
            </div>
          </form>
          <template v-if="modal === 'json'"
            ><p>配置中包含凭据，请妥善保管。</p>
            <textarea class="code" v-model="raw"></textarea
            ><button
              class="primary"
              @click="run(() => op('apply', { Spec: JSON.parse(raw) }))"
            >
              验证并发布
            </button></template
          >
          <template v-if="modal === 'sub'"
            ><p>此链接包含访问凭据。请使用 HTTPS 或本机访问。</p>
            <label>客户端分流<select v-model="subscriptionRouting">
              <option value="cn">国内与局域网直连，其余走代理</option>
              <option value="global">全部走代理（局域网除外）</option>
            </select></label>
            <label class="check"><input type="checkbox" v-model="subscriptionAds" />拦截广告域名（可选）</label>
            <p>sing-box 和 Clash/Mihomo 请导入完整配置。规则由客户端从 GitHub 下载；首次使用需要能连接规则源。</p>
            <p>Shadowrocket：先在首页添加节点订阅，再到「配置」添加并启用分流配置，选择「配置」模式。仅导入节点不会启用分流。</p>
            <p>以下二维码仅包含通用节点订阅。</p>
            <img
              class="mx-auto"
              width="200"
              :src="'/api/qr?id=' + draft.ID"
              alt="订阅二维码"
            />
            <div
              v-for="entry in subscriptionFormats"
              :key="entry.format"
              class="line"
            >
              <b>{{ entry.label }}</b><button
                class="ml-auto"
                @click="copy(subscriptionLink(draft, entry.format, entry.routed))"
              >
                <Copy />复制链接
              </button>
            </div>
            <button
              class="danger mt-5"
              @click="
                confirmOp(
                  '原订阅链接将失效，已下发的访问凭据仍然有效。继续？',
                  'rotate',
                  {
                    User: draft.ID,
                  },
                )
              "
            >
              重置订阅令牌
            </button>
            <button
              class="danger mt-5"
              @click="
                confirmOp(
                  '将更换 UUID、密码和订阅令牌并保留已用流量。客户端必须重新订阅，远端节点同步后生效。确认重置？',
                  'reset',
                  { User: draft.ID },
                )
              "
            >
              重置全部访问凭据
            </button></template
          >
          <p class="err" v-if="error">{{ error }}</p>
        </DialogContent></DialogPortal
      ></DialogRoot
    >
    <div v-if="notice || busy" class="toast">
      {{ busy ? "处理中…" : notice }}
    </div>
  </div>
</template>

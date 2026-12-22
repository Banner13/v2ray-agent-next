// Run exclusively against a disposable local controller.
import { chromium } from "playwright";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { strict as assert } from "node:assert";
const data = process.env.AGENT_TEST_DIR;
if (!data)
  throw new Error("Set AGENT_TEST_DIR to an isolated test data directory");
const password = readFileSync(join(data, "initial-password"), "utf8").trim();
const browser = await chromium.launch({
  executablePath: process.env.CHROMIUM_BIN,
  headless: true,
});
try {
  const page = await browser.newPage({
    viewport: { width: 1280, height: 800 },
  });
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  page.setDefaultTimeout(8000);
  const btn = (name) =>
    page.getByRole("button", { name, exact: true }).first().click();
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await page.goto("http://localhost:" + (process.env.AGENT_TEST_PORT || 19080));
  await page.locator("input[type=password]").fill(password);
  await btn("登录");
  await page.getByText("运行概览").waitFor();
  const api = async (name) =>
    (await page.request.get(new URL("/api/" + name, page.url()).href)).json();
  const d = await api("config");
  assert.equal(d.Spec.Instances.length, 0, "Run only on a fresh controller");
  assert.ok((await api("status")).Versions.xray, "install Xray before running");
  await btn("添加实例");
  await page.getByLabel("名称").fill("test-app");
  await btn("保存并应用");
  await page.locator("[role=dialog]").waitFor({ state: "hidden" });
  await btn("用户与订阅");
  await btn("添加用户");
  await page.getByLabel("名称").fill("alice");
  await page.getByLabel("test-app").check();
  await btn("保存并应用");
  await btn("订阅");
  await page.waitForFunction(
    () => document.querySelector("img")?.naturalWidth > 0,
  );
  const before = (await api("config")).Spec.Users[0];
  // Exercise the actual copy controls and fetch each generated subscription URL.
  await page.evaluate(() => {
    window.testCopiedLink = "";
    navigator.clipboard.writeText = async (text) => { window.testCopiedLink = text; };
  });
  const copySubscription = async (label) => {
    await page.getByText(label, { exact: true }).locator("..").getByRole("button", { name: "复制链接" }).click();
    return new URL(await page.evaluate(() => window.testCopiedLink));
  };
  for (const [label, format] of [
    ["sing-box 1.14+ · 完整配置", "sing-box"],
    ["Clash / Mihomo · 完整配置", "clash"],
    ["Shadowrocket · 分流配置", "shadowrocket"],
  ]) {
    const link = await copySubscription(label);
    assert.equal(link.searchParams.get("format"), format);
    assert.equal(link.searchParams.get("routing"), "cn");
    assert.equal(link.searchParams.has("ads"), false);
    const response = await page.request.get(link.href);
    assert.equal(response.status(), 200);
    assert.match(await response.text(), format === "shadowrocket" ? /ChinaMax/ : /geosite-cn/);
  }
  await page.getByLabel("客户端分流").selectOption("global");
  await page.getByLabel("拦截广告域名（可选）").check();
  const globalLink = await copySubscription("Clash / Mihomo · 完整配置");
  assert.equal(globalLink.searchParams.get("routing"), "global");
  assert.equal(globalLink.searchParams.get("ads"), "1");
  const globalProfile = await (await page.request.get(globalLink.href)).text();
  assert.match(globalProfile, /category-ads-all/);
  assert.doesNotMatch(globalProfile, /geosite-cn/);
  const nodesLink = await copySubscription("Shadowrocket / 通用 · 节点订阅");
  assert.equal(nodesLink.searchParams.get("format"), "base64");
  assert.equal(nodesLink.searchParams.has("routing"), false);
  assert.equal(nodesLink.searchParams.has("ads"), false);
  await page.setViewportSize({ width: 390, height: 844 });
  assert.equal(await page.evaluate(() => document.body.scrollWidth), 390);
  if (process.env.SUBSCRIPTION_SCREENSHOT)
    await page.screenshot({ path: process.env.SUBSCRIPTION_SCREENSHOT });
  await page.setViewportSize({ width: 1280, height: 800 });
  page.once("dialog", (d) => d.accept());
  await btn("重置全部访问凭据");
  await page.locator("[role=dialog]").waitFor({ state: "hidden" });
  const after = (await api("config")).Spec.Users[0];
  for (const field of ["ID", "Token", "Password"])
    assert.ok(after[field] && after[field] !== before[field], "reset " + field);
  assert.match(
    (await api("status")).Nodes.local.Running["test-app"],
    /^running:/,
  );
  for (const name of [
    "节点",
    "实例",
    "用户与订阅",
    "路由与 DNS",
    "证书",
    "流量统计",
    "版本与审计",
    "系统设置",
  ])
    await btn(name);
  await page.getByLabel("当前密码").fill(password);
  await btn("绑定通行密钥");
  await page.getByText("通行密钥验证完成").waitFor();
  assert.equal((await api("keys")).length, 1);
  await btn("退出");
  await btn("使用通行密钥");
  await btn("系统设置");
  await page.getByLabel("当前密码").fill(password);
  page.once("dialog", (d) => d.accept());
  await btn("撤销密钥");
  await page.getByText("通行密钥已撤销").waitFor();
  assert.equal((await api("keys")).length, 0);
  await btn("概览");
  await page.locator(".toast").waitFor({ state: "hidden" });
  await page.evaluate(() => document.fonts.ready);
  if (process.env.SCREENSHOT)
    await page.screenshot({ path: process.env.SCREENSHOT });
  await page.setViewportSize({ width: 390, height: 844 });
  assert.equal(await page.evaluate(() => document.body.scrollWidth), 390);
  assert.deepEqual(errors, []);
  console.log("Browser smoke test passed");
} finally {
  await browser.close();
}

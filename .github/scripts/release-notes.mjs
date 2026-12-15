// 优先使用提交里的双语说明，仅把缺少说明的提交发给模型。
import { execFileSync } from "node:child_process";
// 唯一通道：Cloudflare CI 网关 → VPS Magpie group/low，用本 job 的 GitHub OIDC 令牌鉴权，不需要 Secret。
// 换哪个模型、失败换下一个都由 VPS 上的路由组决定，这里不维护模型列表。与 Block 主仓 scripts/release/release-notes.mjs 一致。
// 失败就退出 1，停止发版，不用拼凑文案。各插件仓库共用同一份。
import { readFileSync, writeFileSync } from "node:fs";

const CHAT_URL = "https://ci-ai.cooool.top/v1/chat/completions";
const AUDIENCE = "cooool-ci-ai";
const MODEL = "group/low";
const MAX_ATTEMPTS = 3;
const RETRY_DELAY_MS = 5_000;
// group/low 可能落到推理模型：推理强度压到 low，单次留 150 秒。
const TIMEOUT_MS = 150_000;

// 每次请求前现取：OIDC 令牌几分钟就过期。
async function oidcToken() {
  const base = process.env.ACTIONS_ID_TOKEN_REQUEST_URL;
  const token = process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  if (!base || !token) throw new Error("没有 OIDC 权限（job 需要 id-token: write）");
  const url = new URL(base);
  url.searchParams.set("audience", AUDIENCE);
  const res = await fetch(url, {
    headers: { authorization: `Bearer ${token}` },
    redirect: "error",
    signal: AbortSignal.timeout(15_000),
  });
  if (!res.ok) throw new Error(`获取 OIDC 令牌失败（HTTP ${res.status}）`);
  const value = (await res.json())?.value;
  if (!value) throw new Error("OIDC 令牌为空");
  return value;
}

const CJK = /[\u3000-\u303f\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\uff00-\uffef]/;
const HAN = /[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]/;
// 允许中文行自然保留 1～3 个单词的产品/界面专有名词，只拦明显的英文长句混入。
const EN_CLAUSE = /[A-Za-z]{2,}(?:['’][A-Za-z]+)?(?:\s+[A-Za-z]+(?:['’][A-Za-z]+)?){3,}/;
const EN_AREA = /^[A-Za-z0-9][A-Za-z0-9&'()/+\- ]{0,40}: \S/;
const ZH_AREA = /^[^：:。\n]{2,18}：\S/;
const EN_SECTIONS = ["New", "Improvements", "Fixes", "Other"];
const ZH_SECTIONS = ["新功能", "改进", "修复", "其他"];

const path = process.argv[2] || "release-notes.md";
const manifest = JSON.parse(readFileSync("manifest.json", "utf8"));
const nameZh = manifest.name?.zh || manifest.id;
const nameEn = manifest.name?.en || manifest.id;
const summaryZh = manifest.summary?.zh || "";
const summaryEn = manifest.summary?.en || "";

const supplied = [];
const missing = [];
const format = ["%H", "%s", ...["Release-Type", "Release-Note", "Release-Note-En"]
  .map(key => `%(trailers:key=${key},valueonly,separator=%x20)`)].join("%x00");
for (const [, id] of readFileSync(path, "utf8").matchAll(/^- .+? \(`([0-9a-f]{7,40})`\)\s*$/gm)) {
  const [sha, subject, type, zh, en] = execFileSync("git", ["show", "-s", "--format=" + format, id],
    { encoding: "utf8" }).trimEnd().split("\0");
  if (/^none$/i.test(zh) || /^none$/i.test(en)) continue;
  const section = ["new", "improvement", "fix", "other"].indexOf(type.toLowerCase());
  if (section >= 0 && zh && en && !/[\r\n]/.test(zh + en)) {
    try {
      supplied.push(validate(`## English\n### ${EN_SECTIONS[section]}\n- ${en}\n\n---\n\n## 中文\n### ${ZH_SECTIONS[section]}\n- ${zh}`, 1));
      continue;
    } catch { /* 旧格式交给补写流程 */ }
  }
  if (!/^(?:ci|docs|chore|test)(?:\([^)]*\))?:\s/i.test(subject)) missing.push({ sha, subject });
}

if (!supplied.length && !missing.length) {
  writeFileSync(path, "## English\n\n### Other\n\n- This is a maintenance release with no user-facing changes.\n\n---\n\n## 中文\n\n### 其他\n\n- 本次为维护版本，没有面向用户的变化。\n");
  console.log("没有可写的提交，写入固定的维护版本说明。");
  process.exit(0);
}

const system = `你是 Block 笔记应用插件「${nameZh}」（${nameEn}）的发版编辑。插件简介：${summaryZh}（${summaryEn}）。只根据给定的提交写这一版的正式更新说明，覆盖所有独立变化；修改同一个功能或连续微调同一问题的提交可以自然合并成一条，不要漏掉独立变化。构建、CI、发版脚本、打包等改动可简要归入 Other。

每条必须以「功能位置」开头，告诉读者去插件的哪里能看到这个变化，格式与 Block 主应用的更新说明一致：

- 格式：中文 \`- 功能位置：具体变化。\`（中文全角冒号），英文 \`- Area: What changed.\`（英文冒号后有空格）。
- 功能位置是用户在这个插件里能找到的地方或功能名，2～8 个汉字或 1～4 个英文单词，例如「设置页」「Git 同步」「WebDAV 同步」「冲突处理」「同步日志」「侧边栏」「编辑器」「快捷键」「图标」「主题」；英文对应 "Settings"、"Git Sync"、"WebDAV Sync"、"Conflicts"、"Sync Log"、"Sidebar"、"Editor"、"Shortcuts"、"Icons"、"Themes"。构建、CI、发版这类条目用「发版流程」/"Release"。
- 冒号后写具体变化，说清改了什么、用户会感受到什么，不要只重复位置名，也不要再写一遍插件名。
- 中英两边同一条的功能位置意思一致。

提交标题是开发者写的英文简写，不能照抄。先弄清这条提交对使用者意味着什么，再分别写英文和中文：

- 英文：完整、正式的句子，像正规产品的发版说明，例如 "WebDAV Sync: An interrupted upload now resumes instead of starting over."。
- 用使用者听得懂的话，不要写基线、指纹、哈希、引用、RPC、配置键这类内部实现词；实在要提，换成用户能感受到的效果。
- 中文：把同一条意思用正式、通顺的简体中文写出来，具体说清改了什么、在哪里能感受到。不要逐词硬译，不要写「修复了一处细节问题」这类空泛套话。
- 两种语言说的是同一件事，信息量一致。

只输出这些部分，不要前言、日期或代码围栏：

## English
### New
### Improvements
### Fixes
### Other

---

## 中文
### 新功能
### 改进
### 修复
### 其他

没有条目的分类整段省略。两边出现的分类要一一对应，同一分类里的条目数量和顺序一致。英文在上，中文在下。每条以 \`- \` 开头，一行一条，英文和中文都用句号结尾。中文行可以自然保留常见的产品或界面专有名词（如 macOS、Markdown、WebDAV、Git），但不要夹带整句英文。不要提交号、文件名、命令或内部框架名。`;

function normalizeItem(raw, isZh) {
  let item = String(raw || "").replace(/\*\*/g, "").replace(/`+/g, "").trim();
  if (isZh) {
    item = item.replace(/^([^：:。\n]{2,18})\s*[：:](?![/\\])\s*(\S)/, (_, area, first) => `${area.trim()}：${first}`);
    item = item.replace(/[.!?]+$/, "。");
    if (!/[。！？]$/.test(item)) item += "。";
  } else {
    item = item.replace(/^([A-Za-z0-9][A-Za-z0-9&'()/+\- ]{0,40})\s*[:：](?![/\\])\s*(\S)/, (_, area, first) => `${area.trim()}: ${first}`);
    item = item.replace(/[。！？]+$/, ".");
    if (!/[.!?]$/.test(item)) item += ".";
  }
  return item;
}

function validate(raw, count) {
  const text = String(raw || "").replace(/^```[a-z]*\n?|\n?```\s*$/g, "").trim();
  const parts = text.split(/^---\s*$/m);
  if (parts.length !== 2) throw new Error("没有用 --- 分成英文和中文两段");
  const [en, zh] = parts.map((p) => p.trim());
  if (!/^## English\s*$/m.test(en) || !/^## 中文\s*$/m.test(zh)) throw new Error("缺少 ## English 或 ## 中文");
  const read = (part, names, isZh) => {
    const buckets = names.map((name) => ({ name, items: [] }));
    let current = null;
    for (const line of part.split("\n").map((l) => l.trim()).filter(Boolean)) {
      if (line.startsWith("## ")) continue;
      const h = line.match(/^### (.+)$/);
      if (h) {
        const idx = names.indexOf(h[1].trim());
        if (idx < 0) throw new Error(`未知分类 ${h[1]}`);
        current = buckets[idx];
        continue;
      }
      const bullet = line.match(/^[-*•]\s+(.+)$/);
      if (!bullet || !current) throw new Error(`多余的行 ${line}`);
      current.items.push(normalizeItem(bullet[1], isZh));
    }
    return buckets.filter((b) => b.items.length > 0);
  };
  const enSec = read(en, EN_SECTIONS, false);
  const zhSec = read(zh, ZH_SECTIONS, true);
  if (!enSec.length || enSec.length !== zhSec.length) throw new Error("中英分类数量不一致");
  let total = 0;
  enSec.forEach((s, i) => {
    const z = zhSec[i];
    if (ZH_SECTIONS[EN_SECTIONS.indexOf(s.name)] !== z.name) throw new Error("中英分类不对应");
    if (s.items.length !== z.items.length || !s.items.length) throw new Error(`分类 ${s.name} 条目数量不一致`);
    for (const item of s.items) {
      if (CJK.test(item)) throw new Error(`英文行含中文：${item}`);
      if (!EN_AREA.test(item)) throw new Error(`英文行缺少 "Area: " 开头：${item}`);
    }
    for (const item of z.items) {
      if (!HAN.test(item)) throw new Error(`中文行没有中文：${item}`);
      if (EN_CLAUSE.test(item.replace(/https?:\/\/\S+/g, " "))) throw new Error(`中文行含大段英文：${item}`);
      if (!ZH_AREA.test(item)) throw new Error(`中文行缺少「功能位置：」开头：${item}`);
    }
    total += s.items.length;
  });
  const minItems = Math.ceil(count / 2);
  if (total < minItems) throw new Error(`条目数过少 ${total}/${count}`);
  const render = (title, secs) => [`## ${title}`, ...secs.flatMap((s) => ["", `### ${s.name}`, "", ...s.items.map((it) => `- ${it}`)])].join("\n");
  return `${render("English", enSec)}\n\n---\n\n${render("中文", zhSec)}\n`;
}

async function generate(commits) {
  const asked = `These are the only commits in this release of the ${nameEn} plugin (${commits.length}):\n\n${commits.map((c) => `- ${c}`).join("\n")}`;
  let lastRaw = "";
  let lastError = "没有生成结果";
  for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt += 1) {
    const messages = [{ role: "system", content: system }, { role: "user", content: asked }];
    if (lastRaw) {
      messages.push({ role: "assistant", content: lastRaw });
      messages.push({ role: "user", content: `The previous draft failed validation (${lastError}). Rewrite it: match sections and bullet counts between English and Chinese, start each bullet with its area ("Area: ..." / "功能位置：..."), keep English above --- and Simplified Chinese below. Output markdown only.` });
    }
    let raw = "";
    try {
      const res = await fetch(CHAT_URL, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${await oidcToken()}` },
        redirect: "error",
        signal: AbortSignal.timeout(TIMEOUT_MS),
        body: JSON.stringify({ model: MODEL, temperature: 0.2, reasoning_effort: "low", messages }),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        const err = new Error(`HTTP ${res.status}`);
        err.fatal = res.status < 500 && res.status !== 429;
        throw err;
      }
      const content = data?.choices?.[0]?.message?.content;
      raw = typeof content === "string" ? content : Array.isArray(content) ? content.map((p) => p?.text || "").join("") : "";
      if (!raw.trim()) throw new Error("返回内容为空");
      return { markdown: validate(raw, commits.length), used: data?.model || MODEL };
    } catch (err) {
      lastError = err?.name === "TimeoutError" ? "请求超时" : String(err?.message || err).slice(0, 160);
      if (err?.fatal) break;
      if (raw.trim()) lastRaw = raw;
      else if (attempt < MAX_ATTEMPTS) await new Promise((done) => setTimeout(done, RETRY_DELAY_MS));
    }
  }
  throw new Error(lastError);
}

function merge(notes) {
  const halves = notes.map(text => text.trim().split(/^---\s*$/m));
  return validate([0, 1].map(i => halves.map(pair => pair[i].trim()).join("\n")).join("\n\n---\n\n"), 1);
}

// AI 可以合并相关提交，因此只复用 SHA 逐个相同的完整前缀。
const cache = process.env.PLUGIN_NOTES_CACHE;
const generated = [];
let reused = 0;
if (cache && missing.length) {
  try {
    const { shas, markdown } = JSON.parse(readFileSync(cache, "utf8"));
    if (Array.isArray(shas) && shas.length && shas.every((sha, i) => sha === missing[i]?.sha)) {
      generated.push(validate(markdown, shas.length));
      reused = shas.length;
    }
  } catch { /* 首次生成或缓存已失效 */ }
}
const pending = missing.slice(reused);
if (pending.length) {
  const { markdown, used } = await generate(pending.map(c => c.subject));
  generated.push(markdown);
  console.log(`补写模型 ${used}`);
  if (cache) {
    try {
      writeFileSync(cache, JSON.stringify({ shas: missing.map(c => c.sha), markdown: merge(generated) }));
    } catch { console.warn("无法保存更新说明缓存"); }
  }
}
writeFileSync(path, merge([...supplied, ...generated]));
console.log(`提交说明 ${supplied.length}，缓存 ${reused}，补写 ${pending.length}`);

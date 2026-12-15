# LinkGuard 灵盾 — 前置恶意链接防护浏览器插件

**LinkGuard（灵盾）** 是一款面向 **Chrome / Edge（Manifest V3）** 的开源浏览器安全扩展，主打 **点击前预检（悬停预检 + 点击瞬间拦截）** 与 **中文互联网高发威胁专项防护**。

---

## 核心特性

1. **悬停预检（0 延迟体验） + 点击前弹窗拦截**
   - 鼠标悬停链接 150ms 后自动后台预检并缓存结果；安全链接点击时 **0 延迟直接放行**。
   - 命中风险链接时在当前页面弹出 **Shadow DOM 安全警告卡片**，支持「返回安全页面」「信任此域名并访问」「忽略风险继续访问」。
   - **跳转参数穿透检测**：自动解析 `?redirect=` / `?url=` / `?goto=` 等开放重定向参数，防止可信站点跳转至钓鱼页面。
2. **搜索引擎结果页风险标注**
   - 在 **百度、必应（Bing）、Google** 搜索结果页提前批量预检外链，在标题旁直接标注「灵盾高危 / 灵盾可疑」徽标，并在百度商业推广条目旁提示谨防假官网/假下载器。
3. **中文互联网高危场景专项增强**
   - **假高速下载器 / 套壳木马识别**：拦截类似 `高速下载器_setup_xxx.exe` 及非可信站点异常小体积安装包。
   - **双扩展名伪装检测**：识别 `.pdf.exe`、`.xlsx.scr` 等伪装文档的可执行程序。
   - **中文高频品牌仿冒检测**：覆盖支付宝、淘宝、微信、QQ、京东、各大银行、12306、顺丰、政务/社保等仿冒域名（含 `0/o`、`1/l` 形近字与 Punycode `xn--`）。
   - **ClickFix 全覆盖剪贴板木马拦截**：同时覆盖传统 `copy` 事件与 `MAIN` 世界 `navigator.clipboard.writeText` API，拦截 `powershell`、`mshta`、`cmd /c`、`curl | sh` 等系统指令。
4. **免配置每日自动更新公开钓鱼/木马库**
   - 插件在安装、浏览器启动过期检查及每 24 小时定时任务中**全自动拉取并合并公开威胁情报**（OpenPhish、Phishing.Database、中文恶意网址库 `CN-Malicious-website-list`），并自动过滤主流官方白名单，无需用户手动配置或点击更新。
5. **多层兜底防护 & 工具栏动态状态**
   - **导航兜底（`webNavigation`）**：拦截 JS 动态跳转或地址栏直接访问的高危站点。
   - **下载守卫（`downloads`）**：高危下载自动暂停并弹出风险审核页，支持一键取消并彻底删除文件。
   - **工具栏动态徽标**：当前页面高危时图标显示 `!`，可疑时显示 `?`。
6. **短链透视与可选云端情报**
   - 内置 Cloudflare Worker 短链展开服务（`worker/shortlink-resolver.js`），安全还原 `t.cn`、`bit.ly` 等短链落地页（含防 SSRF 保护）。
   - 支持在设置页选配 **Google Safe Browsing**、**VirusTotal**、**URLHaus** 及自定义远程规则库。

---

## 本地安装与使用

### 1. 加载扩展到 Chrome / Edge（Windows / macOS / Linux 通用）
1. 打开浏览器扩展管理页面：
   - Chrome：`chrome://extensions/`
   - Edge：`edge://extensions/`
2. 开启右上角的 **「开发者模式」**。
3. 点击 **「加载已解压的扩展程序」**，选择本项目的 `extension/` 目录：
   `/Users/mh/Downloads/github用/LinkGuard/extension`

### 2. macOS Safari 使用指南

由于 Safari 不支持直接加载解压文件夹，本项目提供两种 Safari 接入方式：

#### 方案 A：免 Xcode 即装即用（推荐，适合普通用户）
1. 在 Mac App Store 免费安装开源 Safari 扩展 **[Userscripts](https://apps.apple.com/app/userscripts/id1463298887)**（或 Tampermonkey）。
2. 打开 Safari → **设置 → 扩展**，勾选启用 **Userscripts** 并授予访问所有网页权限。
3. 点击 Safari 工具栏中的 Userscripts 图标，将脚本目录设置（或复制粘贴）为本项目的：
   `userscript/linkguard.user.js`
4. 即可在 Safari 中获得：**悬停预检徽标、点击前高危弹窗拦截、中文仿冒/假下载器识别、Open-Redirect 穿透、百度/必应/Google 搜索风险标注、ClickFix 剪贴板木马拦截**以及**每 24 小时自动同步公开钓鱼库**。

#### 方案 B：使用 Xcode 打包原生 Safari Web Extension
若本机已安装完整版 Xcode，可直接运行一键转换脚本生成 macOS 原生 Safari 扩展工程：

```bash
bash scripts/build_safari.sh
```

> 注：Safari Web Extension 平台本身不提供 `chrome.downloads` API，已自动兼容跳过下载流监控，其余前置点击拦截与网页防护功能完整可用。

### 3. 使用本地靶场测试效果
由于浏览器安全限制，建议通过本地 HTTP 服务打开测试页：

```bash
python3 -m http.server 8765 -d demo
```

然后在浏览器访问 `http://localhost:8765/test-links.html`，即可测试：
- 悬停高危链接时的实时悬浮警示徽标
- 点击仿冒钓鱼、假高速下载器、双扩展名木马时的当前页拦截弹窗
- ClickFix 剪贴板木马拦截弹窗

---

## 部署免费短链还原服务（可选）

使用 Cloudflare Workers 免费额度部署 `worker/shortlink-resolver.js` 后，将 Worker 地址填入插件「设置中心 → Cloudflare Workers 短链还原接口 URL」，即可在点击短链接前自动还原真实落地点并完成二次安全检测。

---

## 自动测试与校验

运行以下命令校验插件配置、图标、JS 语法及全部单元测试：

```bash
python3 tests/verify_extension.py
```

---

## 目录结构

```text
LinkGuard/
├── extension/                 # 可直接加载到浏览器的 MV3 扩展包
│   ├── manifest.json
│   ├── assets/icons/          # 16 / 48 / 128 PNG 图标
│   └── src/
│       ├── core/              # URL 解析、启发式规则、分析引擎、云端客户端、存储封装
│       ├── data/              # 离线威胁规则库 blocklist.json
│       ├── background/        # Service Worker（缓存、短链展开、导航与下载拦截）
│       ├── content/           # Content Script（悬停预检、点击前拦截、Shadow DOM 弹窗、ClickFix 防护）
│       └── pages/             # Popup 弹窗、Options 设置页、Blocked 拦截页
├── worker/                    # Cloudflare Worker 短链还原服务
├── userscript/                # Safari 免 Xcode 独立用户脚本（Userscripts / Tampermonkey）
├── scripts/                   # 图标生成、威胁库构建与 Safari 转换脚本
├── demo/                      # 本地安全测试靶场页面
├── tests/                     # 单元测试与插件完整性校验脚本
└── .github/workflows/         # 每日自动更新 blocklist.json 的 GitHub Actions
```

---

## 免责声明

1. **辅助防护定位**：本项目（LinkGuard 灵盾）仅为浏览器前置链接风险提示与辅助安全工具，用于帮助用户识别常见的钓鱼、诈骗、假下载器及恶意链接特征，**不能替代专业终端杀毒软件、系统防火墙或安全审计工具**，亦不保证对所有未知（Zero-day）或变种恶意威胁实现 100% 拦截。
2. **误报与漏报风险**：启发式规则与公开威胁情报库均可能存在**误报**（将正常网站标记为可疑/高危）或**漏报**（未能及时拦截最新出现的恶意链接）。用户点击“信任此域名”或“忽略风险继续访问”后产生的任何后果，均由用户自行评估与承担。
3. **第三方情报与接口说明**：本项目默认自动同步的公开威胁库（如 OpenPhish、Phishing.Database、CN-Malicious-website-list）以及用户自行选配的第三方 API（如 Google Safe Browsing、VirusTotal、URLHaus、自建短链还原 Worker）均由对应第三方或用户自行提供及维护，其数据准确性、可用性与时效性不由本项目开发者担保。
4. **隐私与数据边界**：在未手动填写第三方云端检测 API 或短链还原接口前，所有链接预检、规则匹配及拦截日志均仅在用户本地浏览器中运行与存储，不会主动收集或上传用户的浏览历史与个人隐私。若用户主动开启或配置第三方云端查询，相关 URL 将按照对应服务商的隐私政策发送至相应接口。
5. **责任限制与合规使用**：本项目按“现状（AS IS）”提供，不作任何明示或暗示的担保。在适用法律允许的最大范围内，作者及贡献者不对因使用或无法使用本项目、或因参考/忽略本项目提示信息而导致的任何直接或间接损失（包括但不限于数据丢失、财产损失、账号被盗或业务中断）承担任何责任。请仅将本项目用于合法的个人或授权终端安全防护与学习研究。

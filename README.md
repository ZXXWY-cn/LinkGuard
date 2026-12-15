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

### 1. 加载扩展到 Chrome / Edge
1. 打开浏览器扩展管理页面：
   - Chrome：`chrome://extensions/`
   - Edge：`edge://extensions/`
2. 开启右上角的 **「开发者模式」**。
3. 点击 **「加载已解压的扩展程序」**，选择本项目的 `extension/` 目录：
   `/Users/mh/Downloads/github用/LinkGuard/extension`

### 2. 使用本地靶场测试效果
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
├── scripts/                   # 图标生成脚本 & 开源威胁库构建脚本
├── demo/                      # 本地安全测试靶场页面
├── tests/                     # 单元测试与插件完整性校验脚本
└── .github/workflows/         # 每日自动更新 blocklist.json 的 GitHub Actions
```

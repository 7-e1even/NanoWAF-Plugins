# NanoWAF Plugins — 官方开源插件市场仓库

本仓库是 **[NanoWAF](https://github.com/7-e1even/NanoWAF)** 的独立开源生态插件仓库，集中维护**组件防护规则包、蜜罐陷阱包、语义诱饵与 AI/扫描器识别扩展包**。

NanoWAF 主引擎本身保持轻量极简、**不内置具体厂商漏洞规则与业务蜜罐**；首次启动时自动从本仓库拉取安装标记为 `recommended: true` 的核心必装插件，其余插件按需在控制台 **「插件市场」** 一键安装或卸载。

## 订阅地址（NanoWAF 已默认配置）

- **主索引（GitHub Raw）**：`https://raw.githubusercontent.com/7-e1even/NanoWAF-Plugins/main/index.json`
- **镜像兜底（jsDelivr CDN）**：`https://cdn.jsdelivr.net/gh/7-e1even/NanoWAF-Plugins@main/index.json`

企业内网可 Fork 本仓库或按相同结构部署到私有 GitHub / Nginx / MinIO，并在 NanoWAF 控制台「插件市场 → 仓库源」中添加订阅。

## 官方插件列表

| 插件 ID | 名称 | 分类 | 推荐默认安装 | 内容概览 |
| --- | --- | --- | :---: | --- |
| `java-framework-cve` | Java 与 Spring 生态防护包 | 漏洞防护 (`protection`) | ✅ | Log4j2 / Fastjson / Struts2 / Spring4Shell / SpEL / Gateway / Actuator / Eureka |
| `enterprise-portal-guard` | 政企 OA 与门户加固包 | 漏洞防护 (`protection`) | ✅ | WebLogic / OA 控制台 / 静态后缀绕过 / 备份归档 / 服务端脚本上传 |
| `cloud-middleware-guard` | 云原生与中间件管理面防护包 | 漏洞防护 (`protection`) | ✅ | Nacos / Druid / Swagger / Grafana / Apache / 云元数据 IMDS SSRF |
| `php-cms-guard` | PHP 与建站 CMS 防护包 | 漏洞防护 (`protection`) | — | ThinkPHP / PHPUnit / WordPress / `.env` / `phpinfo` |
| `core-canary-honeypots` | 核心语义诱饵与基础蜜罐包 | 蜜罐陷阱 (`honeypot`) | ✅ | 5 条零痕迹语义诱饵 + 13 个动态主机/时间自适应高仿真蜜罐（OpenAPI / SourceMap / `.env` / `.git` / pprof / Swagger / phpMyAdmin） |
| `middleware-honeypot-traps` | 中间件与云组件高仿真蜜罐包 | 蜜罐陷阱 (`honeypot`) | — | 12 个生产级管理面高仿真诱捕陷阱（Actuator / Druid / Nacos / Solr / ES / Docker / Consul / K8s / WebLogic / OA） |
| `dynamic-echo-honeypots` | 动态回显反扫描器蜜罐包 | 蜜罐陷阱 (`honeypot`) | — | 3 个无注释破绽动态计算回显陷阱（ThinkPHP Echo / MD5 / 算术校验），专治自动化漏洞扫描器 |
| `ai-agent-deception` | AI Agent 识别与云配置诱捕包 | AI 反制 (`ai_defense`) | ✅ | 5 个 AI Agent UA 特征（CrewAI / AutoGPT / LangChain / Crawl4AI / Firecrawl）+ 生产级云配置 / Compose / GraphiQL 陷阱 |
| `yarx-scanner-traps` | Yarx 全量扫描器反制蜜罐包 | 蜜罐陷阱 (`honeypot`) | — | 202 个无注释破绽扫描器 PoC 回显诱捕陷阱（原生 `X-Request-Id` 追踪 + 自然分布延迟，按需安装） |

## 目录结构

```text
NanoWAF-Plugins/
├── index.json                      # 插件市场总索引（由 CI 自动校验与更新）
├── packs/                          # 所有独立 YAML 插件包
│   ├── java-framework-cve.yaml
│   ├── core-canary-honeypots.yaml
│   └── ...
├── scripts/
│   └── build_index.py              # 插件校验与 index.json 自动生成脚本
└── .github/
    ├── workflows/validate.yml      # PR 校验 & main 自动更新 index.json
    └── PULL_REQUEST_TEMPLATE/new_plugin.md
```

## 如何贡献插件（PR）

1. 在 `packs/` 下新建 `<plugin-id>.yaml`（文件名必须与 YAML 内 `id` 一致，仅限字母、数字、`-`、`_`）：

```yaml
id: my-custom-guard
name: 某组件专项防护插件
version: "1.0.0"
recommended: false
author: YourGitHubHandle
vendor: Vendor / Product
category: protection     # protection | honeypot | ai_defense | custom_patch
tags:
  - 专项防护
cves:
  - CVE-2026-00001
description: 一句话说明防护范围与适用场景。

# 按需包含 rules / traps / lures / ua_signatures 任意一种或多种（同包内禁止拦截规则与蜜罐路径冲突）
rules:
  - id: PLG-MYCOMP-UNAUTH-API
    name: 拦截未授权敏感接口
    category: virtual_patch
    severity: critical
    score: 95
    action: block
    enabled: true
    match_logic: all
    conditions:
      - target: path
        match_type: prefix
        pattern: /legacy/unauth-export
```

2. 运行本地校验并更新 `index.json`：

```bash
python3 scripts/build_index.py --write
```

3. 提交 PR 后，GitHub Actions 会在数秒内完成全量 YAML 语法、正则合法性、ID 唯一性与路径冲突校验；合并到 `main` 后所有 NanoWAF 实例均可一键同步生效。

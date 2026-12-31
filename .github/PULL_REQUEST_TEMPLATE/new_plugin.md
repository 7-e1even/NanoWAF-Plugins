## 新增 / 更新 NanoWAF 生态插件

- **插件 ID**：`例如：vendor-product-guard`
- **插件分类**：`protection`（漏洞防护） / `honeypot`（蜜罐陷阱） / `ai_defense`（AI 反制）
- **适用组件 / 厂商**：`例如：Spring / Nacos / 某 OA 系统`
- **关联 CVE / 场景**：`例如：CVE-2026-XXXXX`
- **说明**：简述适用业务场景与误报风险评估。

## 提交前检查清单

- [ ] 插件放在 `packs/<id>.yaml` 且文件名与 YAML 内 `id` 完全一致
- [ ] 规则 / 诱饵 / 蜜罐 ID 全局唯一，不与其他插件冲突
- [ ] 同包内未对同一路径同时配置硬拦截规则与蜜罐陷阱
- [ ] 仅包含防御性匹配特征或诱捕蜜罐，不包含武器化利用载荷
- [ ] 已运行 `python3 scripts/build_index.py --write` 通过校验并同步更新 `index.json`

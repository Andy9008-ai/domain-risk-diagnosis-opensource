# domain-risk-diagnosis-opensource

开源的域名风险评估引擎。公开一套可解释、可复现的域名风险量化方法：把域名存续所依赖的
根区、顶级域、注册商、权威服务器、网络运营商等资源抽象为"管理角色 + 国家"，
基于**国家冲突概率模型**与**解析依赖树**计算域名风险分（0-100），
并提供管理风险报告与实时技术风险探测。

数据源全部来自公开数据或可插拔的本地/公开接口。

## 特性

- **核心评分模型公开**：国家关系安全系数表、节点风险权重、路径聚合公式、等级阈值全部以常量和注释形式公开（见 [diagnosis/score.go](diagnosis/score.go)）。
- **解析依赖树聚合**：逐节点计算风险，叶子路径风险取中位数，避免单一路径失真。
- **管理风险报告**：按 根区 / 顶级域 / 各级域名 逐层输出 消失 / 劫持 / 停服 风险。
- **技术风险实时探测**：区文件配置、多地区冗余、递归暴露、动态更新、AXFR、DNSSEC 等 13 项检查，基于 miekg/dns 直连权威服务器探测。
- **零数据库依赖**：内置 13 个根服务器与 50+ 常见顶级域的公开数据；可扩展 RDAP、本地 JSON、CIDR 归属库。
- **单二进制部署**：仅一个第三方 Go 依赖（miekg/dns）。

## 快速开始

```bash
# 编译
go build ./...

# 命令行直接评估一个域名
go run ./cmd/server -check example.com
# {"DomainName":"example.com.","Score":32.84,"RiskLevel":3,"RiskLevelDesc":"一般风险"}

# 启动 HTTP 服务（默认 :8080）
go run ./cmd/server -addr :8080
```

> 若网络无法直连权威服务器，可用 `-dns 8.8.8.8:53` 指定递归解析器：SOA/DNSSEC 检查会回退到解析器视角，其余直连探测项标记为"未知"。

## HTTP API

| 接口 | 说明 |
|---|---|
| `GET /api/v1/risk/score?domain=` | 管理风险评分（0-100 + 等级） |
| `GET /api/v1/risk/report?domain=&checkRoot=true` | 管理风险报告（逐区域风险模块 + 综述） |
| `GET /api/v1/risk/tech?domain=` | 技术风险报告（实时 DNS 探测） |
| `GET /healthz` | 健康检查 |

```bash
curl "http://127.0.0.1:8080/api/v1/risk/score?domain=example.com"
```

## 评估方法（概要）

1. **国家冲突概率**：`冲突概率 = 1 - 安全系数(关系类型)`；同国或同一治理区域为 0，依赖国未知按 0.5 处理，跨国务必配置关系数据（见 [diagnosis/score.go](diagnosis/score.go) 中的 `CountryRelationSafetyValMap`）。
2. **节点风险**：节点相关管理角色的冲突概率加权；不同层级采用不同权重（根节点 0.9×(0.7 注册 + 0.3 权威)；顶级域自身 0.6 权威 + 0.4 网络运营商；依赖顶级域 0.3×(0.7 注册 + 0.3 权威)；中间节点 0.7×(0.7 注册 + 0.3 权威)；域名自身 0.53 注册 + 0.31 权威 + 0.16 网络运营商）。
3. **路径与聚合**：路径风险 = `1 - Π(1 - 节点风险)`；所有叶子路径风险的中位数 ×100 为域名风险分。
4. **风险等级**：≤10 无风险，≤20 低，≤50 一般，≤80 较大，>80 重大。

完整公式、参数表与设计说明见 [docs/design.md](docs/design.md)。

## 数据源与扩展

默认数据全部来自公开渠道或内置数据：

| 数据 | 默认实现 | 扩展方式 |
|---|---|---|
| 区域管理机构 | 内置根区 IANA + 50+ 顶级域注册局数据 | `-tld-roles` 覆盖；实现 `provider.RoleProvider` |
| 注册商/注册人 | 无（可选用 RDAP） | `-rdap` 或 `-registrations`（本地 JSON）；实现 `provider.RegistrationProvider` |
| 权威服务器 | 实时 DNS 查询 + 内置根服务器数据 | 实现 `provider.AuthorityServerProvider` |
| 国家双边关系 | 空（关系未知） | `-relations` 加载 JSON，**必须由部署方依据权威数据配置** |
| IP 归属 | 未知 | `-ipinfo` 加载 CIDR JSON；实现 `provider.IPInfoProvider` |

## 命令行参数

| 参数 | 默认值 | 说明 |
|---|---|---|
| `-addr` | `:8080` | HTTP 监听地址 |
| `-dns` | 空（系统解析器） | 递归 DNS 服务器，如 `8.8.8.8:53` |
| `-timeout` | `5s` | 单次 DNS 查询超时 |
| `-reference` | `中国` | 评估基准国（注册信息缺失时的归属国） |
| `-tld-roles` | 空 | 顶级域数据覆盖文件 |
| `-registrations` | 空 | 注册商/注册人 JSON |
| `-rdap` | `false` | 启用 RDAP 查询注册信息 |
| `-relations` | 空 | 国家关系 JSON |
| `-ipinfo` | 空 | IP 归属 CIDR JSON |
| `-tech` | `true` | 启用技术探测接口 |
| `-tech-axfr` | `true` | 启用 AXFR 只读探测 |
| `-check` | 空 | 指定域名时评估并输出 JSON 后退出 |

## 目录结构

```
├── cmd/server/      服务与命令行入口
├── api/             HTTP 路由与响应封装
├── diagnosis/       核心评估引擎（评分模型/解析树/管理风险/技术探测）
├── entity/          领域模型（区域/角色/解析图/报告结构）
├── provider/        数据提供者接口与默认实现（含内置公开数据）
├── examples/        各类数据文件格式示例
└── docs/design.md   系统设计文档
```

## 安全与合规

- 技术探测仅执行只读操作：常规查询、CHAOS 版本查询、空 UPDATE（RFC 2136 规定为空操作，不修改任何记录）、AXFR 读取首包即断开；
- 请仅对你有权评估的域名使用主动探测能力，或在自有监测体系中部署；
- 本项目不内置任何国家双边关系数据，相关结论取决于部署方配置的权威数据。

## License

[MIT](LICENSE)

// Package diagnosis 实现域名风险评估的核心算法：
//
//   - 管理依赖建模：把域名解析依赖的每个区域与权威服务器抽象为"区域 + 管理角色 + 国家"；
//   - 国家冲突概率：基于双边关系类型的安全系数，量化"依赖资源被评估基准国控制"的风险；
//   - 解析树风险聚合：沿解析依赖树逐节点计算风险，取叶子路径风险的中位数作为域名风险分；
//   - 管理风险检查：按根/顶级域/各级域名逐层检查消失、劫持、停服风险；
//   - 技术风险检查：基于实时 DNS 探测检查区文件配置、冗余、开放性、更新权限与协议安全。
package diagnosis

import (
	"errors"
	"net"

	"domain-risk-diagnosis-opensource/entity"
	"domain-risk-diagnosis-opensource/provider"
)

// ProtectionHook 保全钩子：返回 true 时，该管理角色的国家冲突风险不计入评估。
// 原系统从数据库读取保障状态；开源版通过该钩子由部署方注入。
type ProtectionHook func(role entity.RoleType, sourceDomainNode bool) bool

// Config 评估引擎配置。
type Config struct {
	// Roles 管理角色数据源（必填）。
	Roles provider.RoleProvider
	// Authorities 权威服务器数据源（必填）。
	Authorities provider.AuthorityServerProvider
	// CountryRelations 国家双边关系数据源；nil 表示所有跨国家关系未知。
	CountryRelations provider.CountryRelationProvider
	// Protection 保全钩子；nil 表示不启用保全豁免。
	Protection ProtectionHook
	// ReferenceCountry 评估基准国。未从注册信息获得域名归属国时使用该值；
	// 为空时默认"中国"（与原系统一致）。
	ReferenceCountry string
	// Tech 技术风险探测配置。
	Tech TechConfig
}

// Engine 域名风险评估引擎。并发安全（依赖的 provider 需自行保证并发安全）。
type Engine struct {
	roles            provider.RoleProvider
	authorities      provider.AuthorityServerProvider
	relations        provider.CountryRelationProvider
	protection       ProtectionHook
	referenceCountry string
	tech             *TechChecker
}

// New 创建评估引擎。
func New(cfg Config) (*Engine, error) {
	if cfg.Roles == nil {
		return nil, errors.New("Config.Roles 不能为空")
	}
	if cfg.Authorities == nil {
		return nil, errors.New("Config.Authorities 不能为空")
	}
	reference := cfg.ReferenceCountry
	if reference == "" {
		reference = "中国"
	}
	engine := &Engine{
		roles:            cfg.Roles,
		authorities:      cfg.Authorities,
		relations:        cfg.CountryRelations,
		protection:       cfg.Protection,
		referenceCountry: reference,
	}
	if cfg.Tech.Enabled {
		engine.tech = NewTechChecker(cfg.Tech)
	}
	return engine, nil
}

// AssessScore 计算域名管理风险评分（0-100）。
// 评估对象为域名的注册域名（如 a.b.example.com 按 example.com 评估）。
func (e *Engine) AssessScore(domainName string) (entity.DomainRiskScore, error) {
	registrationDomain := entity.GetRegistrationDomain(domainName)
	resolutionGraph, managementGraph, err := e.buildGraphs(registrationDomain)
	if err != nil {
		return entity.DomainRiskScore{}, err
	}
	riskResult, err := e.checkManagementRiskLevel(registrationDomain, resolutionGraph, managementGraph)
	if err != nil {
		return entity.DomainRiskScore{}, err
	}
	return entity.DomainRiskScore{
		DomainName:    entity.NewDomain(domainName).Name(),
		Score:         riskResult.RiskScore,
		RiskLevel:     riskResult.RiskLevel,
		RiskLevelDesc: riskResult.RiskDesc,
	}, nil
}

// AssessOverview 生成域名风险概览。
func (e *Engine) AssessOverview(domainName string) (entity.DomainRiskOverview, error) {
	report, err := e.AssessReport(domainName, true)
	if err != nil {
		return entity.DomainRiskOverview{}, err
	}
	overview := entity.DomainRiskOverview{
		DomainName:        entity.NewDomain(domainName).Name(),
		Registrant:        report.DomainRegistrant.Organization,
		RegistrantCountry: report.DomainRegistrant.Country,
		Registrar:         report.DomainRegistrar.Organization,
		RegistrarCountry:  report.DomainRegistrar.Country,
		IpAddress:         resolveIPAddresses(domainName),
	}
	overview.RiskExists, overview.RiskDesc = report.RiskOverview()
	return overview, nil
}

// resolveIPAddresses 解析域名当前解析地址（仅用于概览展示）。
func resolveIPAddresses(domainName string) []string {
	ips, err := net.LookupIP(domainName)
	if err != nil {
		return []string{}
	}
	result := make([]string, 0, len(ips))
	for _, ip := range ips {
		result = append(result, ip.String())
	}
	return result
}

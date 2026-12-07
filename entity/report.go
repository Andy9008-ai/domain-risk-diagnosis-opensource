package entity

import (
	"strings"
)

// ---------- 技术风险报告 ----------

// RiskCheckItem 单个技术检查项。
type RiskCheckItem struct {
	CheckItemType string // 检查项编码，如 authns_soa
	CheckItemDesc string // 检查项说明
	Status        int    // CHECK_STATUS_*
	StatusDesc    string // 满足/不满足/未知
	RiskDesc      string // 详细结论
}

// RiskCheckModule 技术检查模块（一组检查项）。
type RiskCheckModule struct {
	CheckModuleName string
	RiskItems       []RiskCheckItem
}

// RiskReport 域名技术风险评估报告。
type RiskReport struct {
	DomainName                              string
	Visits                                  int64
	Rank                                    int
	DomainRegistrar                         ManagementRole
	DomainRegistrant                        ManagementRole
	ManagementRisks                         []RiskCheckItem
	RegistrationRisks                       []RiskCheckItem
	RiskReportOverview                      string
	AuthorityResolutionUsageRisks           []RiskCheckItem
	AuthorityResolutionUsageRiskStatus      int
	AuthorityResolutionSecurityRisks        []RiskCheckItem
	AuthorityResolutionSecurityRiskStatus   int
	AuthorityResolutionUsageCheckModules    []RiskCheckModule
	AuthorityResolutionSecurityCheckModules []RiskCheckModule
}

// ---------- 管理风险报告 ----------

// DomainRiskItem 单个管理对象的风险检查结果。
type DomainRiskItem struct {
	ManagementRole     string // 管理角色，如 "顶级域注册局"
	ManagementOrg      string // 管理机构名称
	ManagementResource string // 管理资源（区文件、服务器等）
	ManagementCountry  string // 机构所属国家
	Status             int    // RISK_STATUS_*
	DisappearRisk      int
	HijackRisk         int
	ShutdownRisk       int
	RiskDesc           string
	IsDomestic         bool
}

// DomainRiskModule 单个区域（根/顶级域/各级域名）的风险模块。
type DomainRiskModule struct {
	ModuleName      string
	ZoneName        string
	ManagementRisks []DomainRiskItem
}

// RelyDomainManagementRisk 依赖域名（如 NS 域名、CDN 域名）的管理风险。
type RelyDomainManagementRisk struct {
	DomainName      string
	SourceName      string
	ManagementRisks []DomainRiskModule
}

// DomainRiskReport 域名管理风险评估报告。
type DomainRiskReport struct {
	DomainName                string
	Visits                    int64
	Rank                      int
	DomainRegistrar           ManagementRole
	DomainRegistrant          ManagementRole
	RootHiddden               bool
	RiskScore                 float64
	RiskLevel                 int
	RiskLevelDesc             string
	ReportOverview            string
	IndirectReportOverview    string
	ManagementRisks           []DomainRiskModule
	RelyDomainManagementRisks []RelyDomainManagementRisk
	ProtectionStatus          int
	ProtectionStatusDesc      string
}

// DomainRiskOverview 域名风险概览。
type DomainRiskOverview struct {
	DomainName        string
	Registrar         string
	RegistrarCountry  string
	Registrant        string
	RegistrantCountry string
	IpAddress         []string
	RiskExists        bool
	RiskDesc          string
}

// RiskOverview 汇总报告中的风险结论。
func (r DomainRiskReport) RiskOverview() (bool, string) {
	riskExists := false
	riskDesc := ""

	for _, riskModule := range r.ManagementRisks {
		isRoot := strings.Contains(riskModule.ModuleName, "根")
		isTld := strings.Contains(riskModule.ModuleName, "顶级域")
		is2LevelDomain := strings.Contains(riskModule.ModuleName, "2级")
		moduleRiskExists := false
		for _, riskItem := range riskModule.ManagementRisks {
			if riskItem.Status == RISK_STATUS_EXISTS {
				moduleRiskExists = true
				break
			}
		}
		if moduleRiskExists {
			if isRoot {
				riskDesc += "顶级域" + "、"
			} else if isTld || is2LevelDomain {
				if !strings.Contains(riskDesc, "二级域名") {
					riskDesc += "二级域名" + "、"
				}
			} else {
				riskDesc += "域名" + "、"
			}
			riskExists = true
		}
	}
	if riskExists {
		riskDesc = strings.TrimSuffix(riskDesc, "、") + "存在消失/劫持/停服风险"
	}
	return riskExists, riskDesc
}

// DomainRiskScore 域名风险评分。
type DomainRiskScore struct {
	DomainName    string
	Score         float64
	RiskLevel     int
	RiskLevelDesc string
}

// TldDisappearRiskCheck 顶级域消失风险检查结果。
type TldDisappearRiskCheck struct {
	Tld                  string
	RootZoneRiskStatus   int
	RootServerRiskStatus int
	TldServerRiskStatus  int
	TldIspRiskStatus     int
	RiskLevel            int
	RiskLevelDesc        string
}

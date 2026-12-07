package diagnosis

import (
	"domain-risk-diagnosis-opensource/entity"
)

// AssessReport 生成域名管理风险评估报告（对应原系统 getDomainRiskReportNew）。
// checkRoot=true 时对顶级域一并评估根区/根服务器管理风险。
func (e *Engine) AssessReport(domainName string, checkRoot bool) (entity.DomainRiskReport, error) {
	context := &entity.DomainRiskContext{}
	domain := entity.NewDomain(domainName)
	zones, _ := domain.GetZones()
	managementRoles, err := e.roles.ZoneManagementRoles(zones[len(zones)-1])
	if err != nil {
		return entity.DomainRiskReport{}, err
	}
	riskReport := entity.DomainRiskReport{}
	riskReport.DomainName = entity.NewDomain(domainName).Name()
	riskReport.Visits = 0
	riskReport.Rank = 0
	if zones[len(zones)-1].IsTld() || zones[len(zones)-1].IsRoot() {
		riskReport.RootHiddden = false
	} else {
		riskReport.RootHiddden = true
	}

	for _, managementRole := range managementRoles {
		switch managementRole.Role {
		case entity.REGISTRANT:
			riskReport.DomainRegistrant = managementRole
		case entity.REGISTRAR:
			riskReport.DomainRegistrar = managementRole
		case entity.REGISTRY:
			riskReport.DomainRegistrant = managementRole
		case entity.ROOT_ZONE:
			riskReport.DomainRegistrant = managementRole
		}
	}

	ownerCountry := riskReport.DomainRegistrant.Country

	resolutionGraph, managementGraph, err := e.buildGraphs(domainName)
	if err != nil {
		return riskReport, err
	}
	// 开源版未集成保障状态数据源，保全信息通过 Config.Protection 钩子生效。
	riskReport.ProtectionStatus = 0
	riskReport.ProtectionStatusDesc = ""

	managementRisks, relyDomainRisks, err := e.checkDomainManagementRisk(
		domainName, ownerCountry, domainName, resolutionGraph, managementGraph, checkRoot, context)
	if err != nil {
		return riskReport, err
	}
	riskReport.ManagementRisks = managementRisks
	riskReport.RelyDomainManagementRisks = relyDomainRisks
	riskReport.ReportOverview, riskReport.IndirectReportOverview = buildRiskReportOverview(riskReport)
	return riskReport, nil
}

package diagnosis

import (
	"strconv"
	"strings"

	"domain-risk-diagnosis-opensource/entity"
)

// checkDomainManagementRisk 对域名的每个解析层级做管理风险检查，
// 输出按区域分组的风险模块，以及依赖域名（NS/CDN 域名）的管理风险。
//
// 检查维度：管理角色 ×（消失 / 劫持 / 停服）。
//   - 根风险评估：根区管理机构、根服务器运营机构；
//   - 顶级域风险评估：注册局、权威服务器运营机构、网络运营商；
//   - 各级域名风险评估：注册商、权威服务器运营机构、网络运营商。
func (e *Engine) checkDomainManagementRisk(sourceDomain string, ownerCountry string, domainName string, resolutionGraph entity.ResolutionGraph, managementGraph entity.ManagementGraph, checkRoot bool, context *entity.DomainRiskContext) ([]entity.DomainRiskModule, []entity.RelyDomainManagementRisk, error) {
	relyDomains := make([]entity.RelyDomain, 0)
	managementRiskModules := make([]entity.DomainRiskModule, 0)
	resolutionZones := resolutionGraph.Zones
	isCheckTld := entity.IsTld(sourceDomain)
	for level, zone := range resolutionZones {
		authorityServerSets, _, outerAuthorityRels := resolutionGraph.GetZoneAuthorityServer(zone)
		managementRoles := managementGraph.GetManagementRolesByZone(zone)
		domainRiskModule := entity.DomainRiskModule{}
		if zone.Name == "." {
			if !checkRoot || !isCheckTld {
				continue
			}
			domainRiskModule.ModuleName = "根风险评估"
			// 根区管理机构检查
			zoneManagementRole := entity.ManagementRole{}
			if len(managementRoles) > 0 {
				zoneManagementRole = managementRoles[0]
			}
			zoneRiskItem := entity.DomainRiskItem{
				ManagementRole:     "根区管理机构",
				ManagementResource: "根区文件",
				ManagementOrg:      zoneManagementRole.Organization,
				ManagementCountry:  zoneManagementRole.Country,
				IsDomestic:         checkIsDomestic(zoneManagementRole.Country, ownerCountry),
			}
			riskStatus := entity.RISK_STATUS_NOT_EXISTS
			if !e.protected(entity.ROOT_ZONE, false) {
				riskStatus = e.checkCountryRisk(ownerCountry, zoneManagementRole.Country)
			}
			zoneRiskItem.Status = riskStatus
			if riskStatus == entity.RISK_STATUS_EXISTS {
				zoneRiskItem.RiskDesc = "根区管理机构在国外，存在顶级域消失/劫持风险"
				zoneRiskItem.DisappearRisk = entity.RISK_STATUS_EXISTS
				zoneRiskItem.HijackRisk = entity.RISK_STATUS_EXISTS
			}
			domainRiskModule.ManagementRisks = append(domainRiskModule.ManagementRisks, zoneRiskItem)
			// 根服务器运营机构检查
			for _, authorityServerSet := range authorityServerSets {
				serverManagements := managementGraph.GetManagementRolesByAuthorityServer(authorityServerSet)
				if len(serverManagements) > 0 {
					serverManagement := serverManagements[0]
					serverManagementRiskItem := entity.DomainRiskItem{
						ManagementRole:     "根服务器运营机构",
						ManagementResource: authorityServerSet.Name,
						ManagementOrg:      serverManagement.Organization,
						ManagementCountry:  serverManagement.Country,
						IsDomestic:         checkIsDomestic(serverManagement.Country, ownerCountry),
					}
					riskStatus := entity.RISK_STATUS_NOT_EXISTS
					if !e.protected(entity.ROOT_ZONE, false) {
						riskStatus = e.checkCountryRisk(ownerCountry, serverManagement.Country)
					}
					serverManagementRiskItem.Status = riskStatus
					if riskStatus == entity.RISK_STATUS_EXISTS {
						serverManagementRiskItem.DisappearRisk = entity.RISK_STATUS_EXISTS
						serverManagementRiskItem.HijackRisk = entity.RISK_STATUS_EXISTS
						serverManagementRiskItem.ShutdownRisk = entity.RISK_STATUS_EXISTS
						serverManagementRiskItem.RiskDesc = "根服务器运营机构在国外，存在顶级域消失/劫持/根停服风险"
					}
					domainRiskModule.ManagementRisks = append(domainRiskModule.ManagementRisks, serverManagementRiskItem)
				}
			}
		} else if zone.IsTld() {
			// 顶级域机构检查
			domainRiskModule.ModuleName = "顶级域风险评估"
			domainRiskModule.ZoneName = zone.Name
			var zoneManagementRole = entity.ManagementRole{}
			if len(managementRoles) > 0 {
				zoneManagementRole = managementRoles[0]
			}
			zoneRiskItem := entity.DomainRiskItem{
				ManagementRole:     "顶级域注册局",
				ManagementResource: zone.Name + "顶级域区文件",
				ManagementOrg:      zoneManagementRole.Organization,
				ManagementCountry:  zoneManagementRole.Country,
				IsDomestic:         checkIsDomestic(zoneManagementRole.Country, ownerCountry),
			}
			riskStatus := e.checkCountryRisk(ownerCountry, zoneManagementRole.Country)
			zoneRiskItem.Status = riskStatus
			if riskStatus == entity.RISK_STATUS_EXISTS {
				zoneRiskItem.DisappearRisk = entity.RISK_STATUS_EXISTS
				zoneRiskItem.HijackRisk = entity.RISK_STATUS_EXISTS
				zoneRiskItem.RiskDesc = zone.Name + "顶级域注册局在国外，存在注册域名消失/劫持风险"
			}
			domainRiskModule.ManagementRisks = append(domainRiskModule.ManagementRisks, zoneRiskItem)
			// 顶级域权威服务器运营机构检查（按机构聚合服务器列表）
			serverRiskItemMap := make(map[string]entity.DomainRiskItem, 0)
			for _, authorityServerSet := range authorityServerSets {
				serverManagements := managementGraph.GetManagementRolesByAuthorityServer(authorityServerSet)
				if len(serverManagements) > 0 {
					serverManagement := serverManagements[0]
					var serverManagementRiskItem entity.DomainRiskItem
					if riskItem, ok := serverRiskItemMap[serverManagement.Organization]; ok {
						serverManagementRiskItem = riskItem
					} else {
						serverManagementRiskItem = entity.DomainRiskItem{
							ManagementRole:    "顶级域权威服务器运营机构",
							ManagementOrg:     serverManagement.Organization,
							ManagementCountry: serverManagement.Country,
							IsDomestic:        checkIsDomestic(serverManagement.Country, ownerCountry),
						}
						riskStatus := entity.RISK_STATUS_UNKNOWN
						if e.protected(entity.REGISTRY, false) {
							riskStatus = entity.RISK_STATUS_NOT_EXISTS
						} else {
							riskStatus = e.checkCountryRisk(ownerCountry, serverManagement.Country)
						}
						serverManagementRiskItem.Status = riskStatus
						if riskStatus == entity.RISK_STATUS_EXISTS {
							serverManagementRiskItem.DisappearRisk = entity.RISK_STATUS_EXISTS
							serverManagementRiskItem.HijackRisk = entity.RISK_STATUS_EXISTS
							serverManagementRiskItem.ShutdownRisk = entity.RISK_STATUS_EXISTS
							serverManagementRiskItem.RiskDesc = "顶级域权威服务器运营机构在国外，存在注册域名消失/劫持/顶级域停服风险"
						}
					}
					serverManagementRiskItem.ManagementResource += authorityServerSet.Name + "\n"
					serverRiskItemMap[serverManagement.Organization] = serverManagementRiskItem
				}
			}
			for _, value := range serverRiskItemMap {
				value.ManagementResource = strings.TrimSuffix(value.ManagementResource, "\n")
				domainRiskModule.ManagementRisks = append(domainRiskModule.ManagementRisks, value)
			}
			// 顶级域权威服务器网络运营商检查（仅评估顶级域时展开）
			if isCheckTld {
				for _, authorityServerSet := range authorityServerSets {
					for _, server := range authorityServerSet.Servers {
						serverRiskItem := entity.DomainRiskItem{
							ManagementRole:    "顶级域权威服务器网络运营商",
							ManagementOrg:     server.Isp,
							ManagementCountry: server.Country,
							IsDomestic:        checkIsDomestic(server.Country, ownerCountry),
						}
						if server.IPv4 != "" {
							serverRiskItem.ManagementResource = authorityServerSet.Name + " - " + server.IPv4
						} else {
							serverRiskItem.ManagementResource = authorityServerSet.Name + " - " + server.IPv6
						}
						riskStatus := entity.RISK_STATUS_UNKNOWN
						if e.protected(entity.REGISTRY, false) {
							riskStatus = entity.RISK_STATUS_NOT_EXISTS
						} else {
							riskStatus = e.checkCountryRisk(ownerCountry, server.Country)
						}
						serverRiskItem.Status = riskStatus
						if riskStatus == entity.RISK_STATUS_EXISTS {
							serverRiskItem.ShutdownRisk = entity.RISK_STATUS_EXISTS
							serverRiskItem.RiskDesc = "顶级域权威服务器部署在国外，存在顶级域消失/劫持/顶级域权威服务器停服风险"
						}
						domainRiskModule.ManagementRisks = append(domainRiskModule.ManagementRisks, serverRiskItem)
					}
				}
			}
			// 记录域外权威依赖域名
			for _, outServerRel := range outerAuthorityRels {
				outManagementGraph := managementGraph.GetSubManagementGraphByAuthorityServer(outServerRel.OuterAuthority)
				relyDomains = append(relyDomains, entity.RelyDomain{
					RelyDomainName:        outServerRel.AuthorityResolutionGraph.DomainName,
					SourceDomain:          outServerRel.Zone.Name,
					RelyType:              entity.RELY_TYPE_AUTHORITY,
					DomainResolutionGraph: outServerRel.AuthorityResolutionGraph,
					DomainManagementGraph: outManagementGraph,
				})
			}
		} else {
			// 下级域名（注册域名及其上级中间域名）
			levelStr := strconv.Itoa(level) + "级"
			domainRiskModule.ModuleName = levelStr + "域名风险评估"
			domainRiskModule.ZoneName = zone.Name
			var zoneManagementRole = entity.ManagementRole{}
			for _, management := range managementRoles {
				if management.Role == entity.REGISTRAR {
					zoneManagementRole = management
					break
				}
			}
			zoneRiskItem := entity.DomainRiskItem{
				ManagementRole:     "域名注册商",
				ManagementResource: resolutionZones[1].Name + "顶级域区文件（仅限在其注册的域名）",
				ManagementOrg:      filterPrivacyContent(zoneManagementRole.Organization),
				ManagementCountry:  filterPrivacyContent(zoneManagementRole.Country),
				IsDomestic:         checkIsDomestic(zoneManagementRole.Country, ownerCountry),
			}
			if level > 2 {
				zoneRiskItem.ManagementResource = "上级域名区文件（仅限在其注册的域名）"
			}
			isSourceDomainNode := zone.Name == sourceDomain
			riskStatus := entity.RISK_STATUS_UNKNOWN
			if e.protected(entity.REGISTRAR, isSourceDomainNode) {
				riskStatus = entity.RISK_STATUS_NOT_EXISTS
			} else {
				riskStatus = e.checkCountryRisk(ownerCountry, zoneManagementRole.Country)
			}
			zoneRiskItem.Status = riskStatus
			if riskStatus == entity.RISK_STATUS_EXISTS {
				zoneRiskItem.DisappearRisk = entity.RISK_STATUS_EXISTS
				zoneRiskItem.HijackRisk = entity.RISK_STATUS_EXISTS
				zoneRiskItem.RiskDesc = "注册商在国外，存在注册域名消失/劫持风险"
			}
			domainRiskModule.ManagementRisks = append(domainRiskModule.ManagementRisks, zoneRiskItem)
			// 域名权威服务器运营机构检查
			serverRiskItemMap := make(map[string]entity.DomainRiskItem, 0)
			for _, authorityServerSet := range authorityServerSets {
				serverManagements := managementGraph.GetManagementRolesByAuthorityServer(authorityServerSet)
				if len(serverManagements) > 0 {
					serverManagement := serverManagements[0]
					var serverManagementRiskItem entity.DomainRiskItem
					if riskItem, ok := serverRiskItemMap[serverManagement.Organization]; ok {
						serverManagementRiskItem = riskItem
					} else {
						serverManagementRiskItem = entity.DomainRiskItem{
							ManagementRole:    "域名权威服务器运营机构",
							ManagementOrg:     filterPrivacyContent(serverManagement.Organization),
							ManagementCountry: filterPrivacyContent(serverManagement.Country),
							IsDomestic:        checkIsDomestic(serverManagement.Country, ownerCountry),
						}
						riskStatus := entity.RISK_STATUS_UNKNOWN
						if e.protected(entity.AUTHORITY_SERVER_OPERATOR, isSourceDomainNode) {
							riskStatus = entity.RISK_STATUS_NOT_EXISTS
						} else {
							riskStatus = e.checkCountryRisk(ownerCountry, serverManagement.Country)
						}
						serverManagementRiskItem.Status = riskStatus
						if riskStatus == entity.RISK_STATUS_EXISTS {
							serverManagementRiskItem.DisappearRisk = entity.RISK_STATUS_EXISTS
							serverManagementRiskItem.HijackRisk = entity.RISK_STATUS_EXISTS
							serverManagementRiskItem.ShutdownRisk = entity.RISK_STATUS_EXISTS
							serverManagementRiskItem.RiskDesc = "域名权威服务器运营机构在国外，存在子域名劫持风险"
						}
					}
					serverManagementRiskItem.ManagementResource += authorityServerSet.Name + "\n"
					serverRiskItemMap[serverManagement.Organization] = serverManagementRiskItem
				}
			}
			for _, value := range serverRiskItemMap {
				value.ManagementResource = strings.TrimSuffix(value.ManagementResource, "\n")
				domainRiskModule.ManagementRisks = append(domainRiskModule.ManagementRisks, value)
			}
			// 域名权威服务器网络运营商检查（仅域名自身节点）
			if isSourceDomainNode {
				for _, authorityServerSet := range authorityServerSets {
					for _, server := range authorityServerSet.Servers {
						serverRiskItem := entity.DomainRiskItem{
							ManagementRole:    "域名权威服务器网络运营商",
							ManagementOrg:     server.Isp,
							ManagementCountry: server.Country,
							IsDomestic:        checkIsDomestic(server.Country, ownerCountry),
						}
						if server.IPv4 != "" {
							serverRiskItem.ManagementResource = authorityServerSet.Name + " - " + server.IPv4
						} else {
							serverRiskItem.ManagementResource = authorityServerSet.Name + " - " + server.IPv6
						}
						riskStatus := entity.RISK_STATUS_UNKNOWN
						if e.protected(entity.ISP, isSourceDomainNode) {
							riskStatus = entity.RISK_STATUS_NOT_EXISTS
						} else {
							riskStatus = e.checkCountryRisk(ownerCountry, server.Country)
						}
						serverRiskItem.Status = riskStatus
						if riskStatus == entity.RISK_STATUS_EXISTS {
							serverRiskItem.ShutdownRisk = entity.RISK_STATUS_EXISTS
							serverRiskItem.RiskDesc = "域名权威服务器部署在国外，存在子域名劫持风险"
						}
						domainRiskModule.ManagementRisks = append(domainRiskModule.ManagementRisks, serverRiskItem)
					}
				}
			}
			// 记录域外权威依赖域名
			for _, outServerRel := range outerAuthorityRels {
				outManagementGraph := managementGraph.GetSubManagementGraphByAuthorityServer(outServerRel.OuterAuthority)
				relyDomains = append(relyDomains, entity.RelyDomain{
					RelyDomainName:        outServerRel.AuthorityResolutionGraph.DomainName,
					SourceDomain:          outServerRel.Zone.Name,
					RelyType:              entity.RELY_TYPE_AUTHORITY,
					DomainResolutionGraph: outServerRel.AuthorityResolutionGraph,
					DomainManagementGraph: outManagementGraph,
				})
			}
		}
		managementRiskModules = append(managementRiskModules, domainRiskModule)
	}

	relyDomainManagementRisks := make([]entity.RelyDomainManagementRisk, 0)
	if len(relyDomains) > 0 {
		for _, relyDomain := range relyDomains {
			if relyDomain.DomainResolutionGraph.IsEmpty() || relyDomain.DomainManagementGraph.IsEmpty() {
				continue
			}
			registrationDomain := entity.GetRegistrationDomain(relyDomain.RelyDomainName)
			if context.DomainResolved(registrationDomain) {
				continue
			}
			context.AddDomain(registrationDomain)
			managementRisks, relyManarelyDomainManagementRisks, err := e.checkDomainManagementRisk(sourceDomain, ownerCountry, relyDomain.RelyDomainName, relyDomain.DomainResolutionGraph, relyDomain.DomainManagementGraph, false, context)
			if err != nil {
				continue
			}
			relyDomainManagementRisk := entity.RelyDomainManagementRisk{}
			relyDomainManagementRisk.DomainName = relyDomain.RelyDomainName
			relyDomainManagementRisk.SourceName = relyDomain.SourceDomain
			relyDomainManagementRisk.ManagementRisks = managementRisks
			relyDomainManagementRisks = append(relyDomainManagementRisks, relyDomainManagementRisk)
			relyDomainManagementRisks = append(relyDomainManagementRisks, relyManarelyDomainManagementRisks...)
		}
	}

	return managementRiskModules, relyDomainManagementRisks, nil
}

// filterPrivacyContent 将 WHOIS/RDAP 的隐私保护占位符归一化。
func filterPrivacyContent(content string) string {
	if strings.Contains(content, "REDACTED FOR PRIVACY") {
		return "隐私保护"
	}
	return content
}

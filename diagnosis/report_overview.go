package diagnosis

import (
	"fmt"
	"strings"

	"domain-risk-diagnosis-opensource/entity"
)

// buildRiskReportOverview 生成直接风险与间接风险摘要。
// 直接风险：域名自身依赖的管理对象（注册商/权威运营机构/网络运营商/CDN）在国外的后果描述；
// 间接风险：域名依赖的注册域名（NS/CDN 域名）被国外机构管理带来的传导风险。
func buildRiskReportOverview(riskReport entity.DomainRiskReport) (string, string) {
	if riskReport.DomainRegistrant.Country == "" {
		return "风险未知：", "风险未知："
	}
	domainName := riskReport.DomainName
	managementRisks := riskReport.ManagementRisks
	relyManagementRisks := riskReport.RelyDomainManagementRisks
	reportOverview := ""
	indirectOverview := ""
	domain := entity.NewDomain(domainName)
	zones, _ := domain.GetZones()
	tldZone := entity.Zone{}
	sldZone := entity.Zone{}
	tldRegistryRisk := true
	if len(zones) > 1 {
		tldZone = zones[1]
	}
	if len(zones) > 2 {
		sldZone = zones[2]
	}
	end := len(managementRisks)
	for i := len(managementRisks) - 1; i >= 0; i-- {
		managementRisk := managementRisks[i]
		// 最近节点（域名自身）
		if i == end-1 {
			subManagementRisks := managementRisk.ManagementRisks
			checkIsp := false
			allServer := true
			endZoneOverview := ""
			endZoneIndirectOverview := ""
			for _, riskItem := range subManagementRisks {
				if riskItem.ManagementRole == "域名注册商" && riskItem.Status == entity.RISK_STATUS_EXISTS {
					endZoneOverview += fmt.Sprintf("域名注册商劫持风险：\"%s\"使用的注册商%s在国外，可能将\"%s\"DNS记录从\"%s\"区文件删除或篡改，引发\"%s\"劫持风险\n", domainName, riskItem.ManagementOrg, domainName, tldZone.Name, domainName)
				} else if riskItem.ManagementRole == "域名权威服务器运营机构" {
					if riskItem.Status == entity.RISK_STATUS_EXISTS {
						endZoneOverview += fmt.Sprintf("域名权威服务器运营机构劫持风险：\"%s\"权威服务器运营%s在国外，可能将\"%s\"子域名DNS记录从\"%s\"区文件删除或篡改及服务停服，引发\"%s\"子域名消失/劫持/停服风险\n", domainName, riskItem.ManagementOrg, domainName, domainName, domainName)
					}
				} else if riskItem.ManagementRole == "域名权威服务器网络运营商" {
					if riskItem.Status == entity.RISK_STATUS_EXISTS && !checkIsp {
						endZoneOverview += fmt.Sprintf("域名权威服务器网络运营商停服风险：\"%s\"域名全部权威服务器包括%s等部署在国外，当地网络运营商%s可能停止服务器网络服务，引发\"%s\"断网停服风险\n", domainName, riskItem.ManagementResource, riskItem.ManagementOrg, domainName)
						checkIsp = true
					} else if riskItem.Status != entity.RISK_STATUS_EXISTS {
						allServer = false
					}
				} else if riskItem.ManagementRole == "CDN服务商" {
					if riskItem.Status == entity.RISK_STATUS_EXISTS {
						endZoneOverview += fmt.Sprintf("CDN域名\"%s\"使用的CDN服务商%s在国外，可能将\"%s\"地址删除或篡改以及域名服务停服，引发\"%s\"域名消失/劫持/解析停服风险\n", riskItem.ManagementResource, riskItem.ManagementOrg, riskItem.ManagementResource, domainName)
					} else if checkCdnDomainRiskDesc, exists := checkCDNDomainRisk(domainName, riskItem, relyManagementRisks); exists {
						endZoneOverview += checkCdnDomainRiskDesc
					}
				}
				if riskItem.ManagementRole == "域名权威服务器运营机构" && riskItem.Status != entity.RISK_STATUS_EXISTS {
					checkNsTldRiskDesc, exists := checkNsDomainRisk(domainName, riskItem, relyManagementRisks)
					if exists {
						endZoneIndirectOverview += checkNsTldRiskDesc
					}
				}
			}
			if !allServer {
				endZoneOverview = strings.Replace(endZoneOverview, "\""+domainName+"\"域名全部权威服务器", "\""+domainName+"\"域名部分权威服务器", 1)
			}
			reportOverview += endZoneOverview
			indirectOverview += endZoneIndirectOverview
		} else if strings.HasPrefix(managementRisk.ModuleName, "2级域名") {
			sldReportOverview := ""
			subManagementRisks := managementRisk.ManagementRisks
			for _, riskItem := range subManagementRisks {
				if riskItem.ManagementRole == "域名权威服务器运营机构" {
					if riskItem.Status == entity.RISK_STATUS_EXISTS {
						sldReportOverview += fmt.Sprintf("2级域名权威服务器运营机构劫持风险：\"%s\"权威服务器运营机构%s在国外，可能将\"%s\"DNS记录从\"%s\"区文件删除、篡改，引发\"%s\"劫持风险\n", sldZone.Name, riskItem.ManagementOrg, domainName, sldZone.Name, domainName)
					}
				}
				if riskItem.ManagementRole == "域名权威服务器运营机构" && riskItem.Status != entity.RISK_STATUS_EXISTS {
					checkNsTldRiskDesc, exists := checkNsDomainRisk(sldZone.Name, riskItem, relyManagementRisks)
					if exists {
						indirectOverview += checkNsTldRiskDesc
					}
				}
			}
			reportOverview += sldReportOverview
		}

		if strings.Contains(managementRisk.ModuleName, "顶级域") {
			subManagementRisks := managementRisk.ManagementRisks
			checkIsp := false
			allTldServer := true
			tldReportOverview := ""
			prefix := tldZone.Name
			for _, riskItem := range subManagementRisks {
				if riskItem.ManagementRole == "顶级域注册局" && riskItem.Status == entity.RISK_STATUS_EXISTS {
					tldRegistryRisk = false
					tldReportOverview += fmt.Sprintf("顶级域注册局劫持风险：\"%s\"顶级域注册局%s在国外，可能将\"%s\"DNS记录从\"%s\"区文件删除、篡改，引发\"%s\"劫持风险\n", prefix, riskItem.ManagementOrg, domainName, tldZone.Name, domainName)
				} else if riskItem.ManagementRole == "顶级域权威服务器运营机构" && riskItem.Status == entity.RISK_STATUS_EXISTS {
					if zones[len(zones)-1].IsTld() {
						tldReportOverview += fmt.Sprintf("顶级域权威服务器运营机构消失风险：\"%s\"权威服务器运营机构%s在国外，可能会停止服务，引发\"%s\"消失风险\n", prefix, riskItem.ManagementOrg, domainName)
					} else {
						tldReportOverview += fmt.Sprintf("顶级域权威服务器运营机构劫持风险：\"%s\"权威服务器运营机构%s在国外，可能将\"%s\"DNS记录从服务器上\"%s\"区文件删除、篡改，引发\"%s\"劫持风险\n", prefix, riskItem.ManagementOrg, domainName, tldZone.Name, domainName)
					}
				} else if zones[len(zones)-1].IsTld() && tldRegistryRisk && riskItem.ManagementRole == "顶级域权威服务器网络运营商" {
					if riskItem.Status == entity.RISK_STATUS_EXISTS && !checkIsp {
						tldReportOverview += fmt.Sprintf("顶级域权威服务器网络运营商消失风险：\"%s\"全部权威服务器包括%s等部署在国外，当地网络运营商%s可能会停止服务器网络服务，最终引发\"%s\"消失风险\n", prefix, strings.ReplaceAll(riskItem.ManagementResource, "\n", "、"), riskItem.ManagementOrg, domainName)
						checkIsp = true
					} else if riskItem.Status != entity.RISK_STATUS_EXISTS {
						allTldServer = false
					}
				}
			}
			if !allTldServer {
				tldReportOverview = strings.Replace(tldReportOverview, "全部", "部分", 1)
			}
			reportOverview += tldReportOverview
		}

		if strings.Contains(managementRisk.ModuleName, "根") && zones[len(zones)-1].IsTld() && riskReport.DomainRegistrant.Country != "美国" {
			subManagementRisks := managementRisk.ManagementRisks
			checkRootAuthority := false
			for _, riskItem := range subManagementRisks {
				if riskItem.ManagementRole == "根区管理机构" && riskItem.Status == entity.RISK_STATUS_EXISTS {
					if tldRegistryRisk {
						reportOverview += fmt.Sprintf("根区管理机构消失风险：根区管理机构%s在国外，可能将\"%s\"DNS记录从根区删除、篡改，引发\"%s\"消失风险\n", riskItem.ManagementOrg, tldZone.Name, tldZone.Name)
					}
				} else if riskItem.ManagementRole == "根服务器运营机构" && riskItem.Status == entity.RISK_STATUS_EXISTS && !checkRootAuthority {
					reportOverview += fmt.Sprintf("根服务器运营机构消失风险：根服务器运营机构%s等在国外，可能将\"%s\"DNS记录从根区删除、篡改，引发\"%s\"消失风险\n", riskItem.ManagementOrg, tldZone.Name, tldZone.Name)
					checkRootAuthority = true
				}
			}
		}
	}

	reportOverview = mergeDuplicateOverview(reportOverview)
	indirectOverview = mergeDuplicateOverview(indirectOverview)
	if reportOverview == "" {
		reportOverview = "无风险："
	}
	if indirectOverview == "" {
		indirectOverview = "无风险："
	}
	return reportOverview, indirectOverview
}

// mergeDuplicateOverview 合并摘要中同标题的多条描述。
func mergeDuplicateOverview(reportOverview string) string {
	if reportOverview == "" {
		return reportOverview
	}
	lineHeads := make([]string, 0)
	lineHeadBodyMap := make(map[string][]string, 0)
	lines := strings.Split(reportOverview, "\n")
	for _, line := range lines {
		lineParts := strings.Split(line, "：")
		if len(lineParts) < 2 {
			continue
		}
		lineHead := lineParts[0]
		body := make([]string, 0)
		if v, ok := lineHeadBodyMap[lineHead]; ok {
			body = v
		} else {
			lineHeads = append(lineHeads, lineHead)
		}
		body = append(body, lineParts[1])
		lineHeadBodyMap[lineHead] = body
	}
	reportOverview = ""
	for _, lineHead := range lineHeads {
		v := lineHeadBodyMap[lineHead]
		bodyStr := strings.Join(v, ";")
		reportOverview += lineHead + "：" + bodyStr + "\n"
	}
	return strings.TrimSuffix(reportOverview, "\n")
}

// checkNsDomainRisk 生成权威依赖域名（NS 域名）管理风险的间接风险描述。
func checkNsDomainRisk(domainName string, nsRiskItem entity.DomainRiskItem, risks []entity.RelyDomainManagementRisk) (string, bool) {
	nsList := strings.Split(nsRiskItem.ManagementResource, "\n")
	domainRisk := entity.RelyDomainManagementRisk{}
	choosNs := false
	for _, ns := range nsList {
		for _, risk := range risks {
			if entity.GetRegistrationDomain(ns) == risk.DomainName {
				domainRisk = risk
				choosNs = true
				break
			}
		}
		if choosNs {
			break
		}
	}
	if domainRisk.DomainName == "" {
		return "", false
	}
	if len(domainRisk.ManagementRisks) == 0 {
		return "", false
	}
	nsDomainName := entity.GetRegistrationDomain(domainRisk.DomainName)
	nsDomain := entity.NewDomain(nsDomainName)
	nsZones, _ := nsDomain.GetZones()
	if len(nsZones) < 2 {
		return "", false
	}
	tldZone := nsZones[1]
	nsReportOverview := ""
	checkNs := false
	domainRskModule := domainRisk.ManagementRisks[len(domainRisk.ManagementRisks)-1]
	for _, riskItem := range domainRskModule.ManagementRisks {
		if riskItem.ManagementRole == "域名注册商" && riskItem.Status == entity.RISK_STATUS_EXISTS {
			nsReportOverview += fmt.Sprintf("域名注册商劫持风险：权威域名\"%s\"使用的注册商%s在国外，可能将\"%s\"DNS记录从\"%s\"区文件删除、篡改，引发\"%s\"劫持风险\n", domainRisk.DomainName, riskItem.ManagementOrg, nsDomainName, tldZone.Name, domainName)
		} else if riskItem.ManagementRole == "域名权威服务器运营机构" && riskItem.Status == entity.RISK_STATUS_EXISTS && !checkNs {
			nsReportOverview += fmt.Sprintf("域名权威服务器运营机构劫持风险：权威域名\"%s\"权威服务器运营机构%s在国外，可能将\"%s\"DNS记录从\"%s\"区文件删除、篡改，引发\"%s\"劫持风险\n", domainRisk.DomainName, riskItem.ManagementOrg, domainRisk.DomainName, nsDomainName, domainName)
			checkNs = true
		}
	}
	tldReportOverview := ""
	tldRiskModule := domainRisk.ManagementRisks[0]
	for _, riskItem := range tldRiskModule.ManagementRisks {
		if riskItem.ManagementRole == "顶级域注册局" && riskItem.Status == entity.RISK_STATUS_EXISTS {
			tldReportOverview += fmt.Sprintf("顶级域注册局劫持风险：权威域名\"%s\"的\"%s\"顶级域注册局%s在国外，可能将\"%s\"DNS记录从\"%s\"区文件删除、篡改，引发\"%s\"劫持风险\n", domainRisk.DomainName, tldZone.Name, riskItem.ManagementOrg, nsDomainName, tldZone.Name, domainName)
		} else if riskItem.ManagementRole == "顶级域权威服务器运营机构" && riskItem.Status == entity.RISK_STATUS_EXISTS {
			tldReportOverview += fmt.Sprintf("顶级域权威服务器运营机构劫持风险：权威域名\"%s\"的\"%s\"顶级域权威服务器运营机构%s在国外，可能将\"%s\"DNS记录从服务器上\"%s\"区文件删除、篡改，引发\"%s\"权威域名\"%s\"劫持风险\n", domainRisk.DomainName, tldZone.Name, riskItem.ManagementOrg, nsDomainName, tldZone.Name, domainName, domainRisk.DomainName)
		}
	}
	nsReportOverview += tldReportOverview

	if nsReportOverview != "" {
		return nsReportOverview, true
	}
	return "", false
}

// checkCDNDomainRisk 生成 CDN 依赖域名管理风险的间接风险描述。
func checkCDNDomainRisk(domainName string, cdnRiskItem entity.DomainRiskItem, risks []entity.RelyDomainManagementRisk) (string, bool) {
	relyDomain := cdnRiskItem.ManagementResource
	domainRisk := entity.RelyDomainManagementRisk{}
	for _, risk := range risks {
		if relyDomain == risk.DomainName {
			domainRisk = risk
			break
		}
	}
	if domainRisk.DomainName == "" {
		return "", false
	}
	if len(domainRisk.ManagementRisks) == 0 {
		return "", false
	}
	nsDomainName := entity.GetRegistrationDomain(domainRisk.DomainName)
	nsDomain := entity.NewDomain(nsDomainName)
	nsZones, _ := nsDomain.GetZones()
	if len(nsZones) < 2 {
		return "", false
	}
	tldZone := nsZones[1]
	nsReportOverview := ""
	checkNs := false
	checkIsp := false
	allServer := true
	domainRskModule := domainRisk.ManagementRisks[len(domainRisk.ManagementRisks)-1]
	for _, riskItem := range domainRskModule.ManagementRisks {
		if riskItem.ManagementRole == "域名注册商" && riskItem.Status == entity.RISK_STATUS_EXISTS {
			nsReportOverview += fmt.Sprintf("CDN\"%s\"使用的注册商%s在国外，可能将\"%s\"DNS记录从\"%s\"区文件删除或篡改，引发\"%s\"消失/劫持风险，最终引发\"%s\"消失/劫持风险\n", relyDomain, riskItem.ManagementOrg, nsDomainName, tldZone.Name, relyDomain, domainName)
		} else if riskItem.ManagementRole == "域名权威服务器运营机构" && riskItem.Status == entity.RISK_STATUS_EXISTS && !checkNs {
			nsReportOverview += fmt.Sprintf("CDN\"%s\"权威服务器运营机构%s在国外，可能将\"%s\"DNS记录从\"%s\"区文件删除或篡改，引发\"%s\"消失/劫持风险，最终引发\"%s\"消失/劫持风险\n", relyDomain, riskItem.ManagementOrg, relyDomain, nsDomainName, relyDomain, domainName)
			checkNs = true
		} else if riskItem.ManagementRole == "域名权威服务器网络运营商" {
			if riskItem.Status == entity.RISK_STATUS_EXISTS && !checkIsp {
				nsReportOverview += fmt.Sprintf("CDN\"%s\"全部域名权威服务器包括%s等部署在国外，当地网络运营商%s可能停止服务器网络服务，引发\"%s\"权威域名\"%s\"解析停服风险，最终引发\"%s\"域名停服风险\n", relyDomain, riskItem.ManagementResource, riskItem.ManagementOrg, nsDomainName, domainRisk.DomainName, domainName)
				checkIsp = true
			} else if riskItem.Status != entity.RISK_STATUS_EXISTS {
				allServer = false
			}
		}
	}
	if !allServer {
		nsReportOverview = strings.Replace(nsReportOverview, "全部", "部分", 1)
	}
	checkTldIsp := false
	allTldServer := true
	tldRiskModule := domainRisk.ManagementRisks[0]
	tldReportOverview := ""
	for _, riskItem := range tldRiskModule.ManagementRisks {
		if riskItem.ManagementRole == "顶级域注册局" && riskItem.Status == entity.RISK_STATUS_EXISTS {
			tldReportOverview += fmt.Sprintf("CDN域名%s的\"%s\"顶级域注册局%s在国外，可能将\"%s\"DNS记录从\"%s\"区文件删除或篡改，引发\"%s\"消失/劫持风险\n", relyDomain, tldZone.Name, riskItem.ManagementOrg, nsDomainName, tldZone.Name, domainName)
		} else if riskItem.ManagementRole == "顶级域权威服务器运营机构" && riskItem.Status == entity.RISK_STATUS_EXISTS {
			tldReportOverview += fmt.Sprintf("CDN域名\"%s\"的\"%s\"顶级域权威服务器运营机构%s在国外，可能将\"%s\"DNS记录从服务器上\"%s\"区文件删除或篡改，引发\"%s\"权威域名\"%s\"消失/劫持风险\n", relyDomain, tldZone.Name, riskItem.ManagementOrg, nsDomainName, tldZone.Name, domainName, domainRisk.DomainName)
		} else if riskItem.ManagementRole == "顶级域权威服务器网络运营商" {
			if riskItem.Status == entity.RISK_STATUS_EXISTS && !checkTldIsp {
				tldReportOverview += fmt.Sprintf("\"%s\"顶级域权威服务器%s等部署在国外，当地网络运营商%s可能会停止服务器网络服务，引发\"%s\"权威域名\"%s\"解析停服风险\n", tldZone.Name, strings.ReplaceAll(riskItem.ManagementResource, "\n", "、"), riskItem.ManagementOrg, domainName, domainRisk.DomainName)
				checkTldIsp = true
			} else if riskItem.Status != entity.RISK_STATUS_EXISTS {
				allTldServer = false
			}
		}
	}
	if !allTldServer {
		tldReportOverview = strings.Replace(tldReportOverview, "全部", "部分", 1)
	}
	nsReportOverview += tldReportOverview

	if nsReportOverview != "" {
		return nsReportOverview, true
	}
	return "", false
}

package diagnosis

import (
	"domain-risk-diagnosis-opensource/entity"
)

// buildResolutionTree 由解析图与管理图构建解析依赖树。
// 每个区域节点的 RelatedManagementRoles = 区域管理机构 + 该区域权威服务器运营机构。
func (e *Engine) buildResolutionTree(resolutionGraph entity.ResolutionGraph, managementGraph entity.ManagementGraph) (*entity.ResolutionTree, error) {
	zones := resolutionGraph.Zones
	return buildResolutionTree(zones, resolutionGraph, managementGraph), nil
}

func buildResolutionTree(zones []entity.Zone, resolutionGraph entity.ResolutionGraph, managementGraph entity.ManagementGraph) *entity.ResolutionTree {
	resolutionTree := entity.NewEmptyResolutionTree()
	if len(zones) == 0 {
		return &resolutionTree
	}
	isCheckTld := zones[len(zones)-1].IsTld()
	for _, zone := range zones {
		_, authorityRels, outerAuthorityRels := resolutionGraph.GetZoneAuthorityServer(zone)
		if zone.IsRoot() && !isCheckTld {
			// 普通域名的评估不考虑根节点风险，根区域仅保留占位节点（节点风险恒为 0）。
			resolutionNode := entity.ResolutionPathNode{
				ServerNode:             entity.AuthorityServer{},
				Zone:                   zone,
				IsVirtual:              false,
				RelatedManagementRoles: make([]entity.ManagementRole, 0),
			}
			resolutionTree.AddNode(&resolutionNode)
			resolutionTree.UpdateEndNodes()
			continue
		}
		// 按"运营机构国家|运营商国家"去重节点，避免同国家组合的重复路径干扰中位数。
		operatorAndIspCountryMap := make(map[string]bool)
		for _, authorityRel := range authorityRels {
			zoneManagementRoles := managementGraph.GetManagementRolesByZone(authorityRel.Zone)
			serverManagementRoles := managementGraph.GetManagementRolesByAuthorityServer(authorityRel.InnerAuthority)
			managementRoles := make([]entity.ManagementRole, 0, len(zoneManagementRoles)+len(serverManagementRoles))
			managementRoles = append(managementRoles, zoneManagementRoles...)
			managementRoles = append(managementRoles, serverManagementRoles...)
			operatorCountryCode := ""
			for _, role := range serverManagementRoles {
				if role.Role == entity.AUTHORITY_SERVER_OPERATOR || role.Role == entity.ROOT_SERVER_OPERATOR {
					operatorCountryCode = role.CountryCode
				}
			}
			for _, authorityServer := range authorityRel.InnerAuthority.Servers {
				if authorityServer.IPType == "ipv6" {
					continue
				}
				key := operatorCountryCode + "|" + authorityServer.CountryCode
				if operatorAndIspCountryMap[key] {
					continue
				}
				operatorAndIspCountryMap[key] = true
				resolutionNode := entity.ResolutionPathNode{
					ServerNode:             authorityServer,
					Zone:                   zone,
					IsVirtual:              false,
					RelatedManagementRoles: managementRoles,
				}
				resolutionTree.AddNode(&resolutionNode)
			}
		}

		// 域外权威依赖：递归构建 NS 域名自身的解析子树。
		authorityRegistrationDomainMap := make(map[string]bool)
		for _, outerAuthorityRel := range outerAuthorityRels {
			zoneManagementRoles := managementGraph.GetManagementRolesByZone(outerAuthorityRel.Zone)
			serverManagementRoles := managementGraph.GetManagementRolesByAuthorityServer(outerAuthorityRel.OuterAuthority)
			managementRoles := make([]entity.ManagementRole, 0, len(zoneManagementRoles)+len(serverManagementRoles))
			managementRoles = append(managementRoles, zoneManagementRoles...)
			managementRoles = append(managementRoles, serverManagementRoles...)
			authorityRegistrationDomain := entity.GetRegistrationDomain(outerAuthorityRel.OuterAuthority.Name)
			operatorCountryCode := ""
			for _, role := range serverManagementRoles {
				if role.Role == entity.AUTHORITY_SERVER_OPERATOR {
					operatorCountryCode = role.CountryCode
				}
			}
			authorityResolutionTree := &entity.ResolutionTree{}
			if !outerAuthorityRel.AuthorityResolutionGraph.IsEmpty() {
				subManagementGraph := managementGraph.GetSubManagementGraphByAuthorityServer(outerAuthorityRel.OuterAuthority)
				authorityResolutionTree = buildResolutionTree(outerAuthorityRel.AuthorityResolutionGraph.Zones, outerAuthorityRel.AuthorityResolutionGraph, subManagementGraph)
			}
			for _, authorityServer := range outerAuthorityRel.OuterAuthority.Servers {
				if authorityServer.IPType == "ipv6" {
					continue
				}
				key := authorityRegistrationDomain + "|" + operatorCountryCode + "|" + authorityServer.CountryCode
				if authorityRegistrationDomainMap[key] {
					continue
				}
				authorityRegistrationDomainMap[key] = true
				resolutionNode := entity.ResolutionPathNode{
					ServerNode:             authorityServer,
					Zone:                   zone,
					IsVirtual:              false,
					RelatedManagementRoles: managementRoles,
				}
				if authorityResolutionTree.FirstNode != nil {
					authorityResolutionTree.AddNode(&resolutionNode)
				} else {
					resolutionTree.AddNode(&resolutionNode)
				}
			}
			if authorityResolutionTree.FirstNode != nil {
				resolutionTree.AddSubTree(authorityResolutionTree)
			}
		}
		resolutionTree.UpdateEndNodes()
	}
	return &resolutionTree
}

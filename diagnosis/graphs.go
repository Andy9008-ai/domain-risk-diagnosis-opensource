package diagnosis

import (
	"strings"

	"domain-risk-diagnosis-opensource/entity"
)

// buildGraphs 构建域名的解析图与管理图。
func (e *Engine) buildGraphs(domainName string) (entity.ResolutionGraph, entity.ManagementGraph, error) {
	resolutionGraphMap := make(map[string]*entity.ResolutionGraph)
	resolutionGraph, err := e.buildResolutionGraph(domainName, domainName, false, &resolutionGraphMap)
	if err != nil {
		return resolutionGraph, entity.ManagementGraph{}, err
	}
	managementGraph, err := e.buildManagementGraph(domainName, resolutionGraph)
	if err != nil {
		return resolutionGraph, managementGraph, err
	}
	return resolutionGraph, managementGraph, nil
}

// buildManagementGraph 由解析图 + 角色数据源构建管理图。
// 对每个区域查询其管理机构；对每个权威服务器组查询其运营机构；
// 对域外权威服务器，递归构建其自身注册域名的管理子图。
func (e *Engine) buildManagementGraph(domainName string, resolutionGraph entity.ResolutionGraph) (entity.ManagementGraph, error) {
	zoneManagementRels := make([]entity.ZoneManagementRel, 0)
	totalManagementRoles := make([]entity.ManagementRole, 0)
	authorityManagementRels := make([]entity.AuthorityManagementRel, 0)
	zoneAuthorityManagementRels := make([]entity.ZoneAuthorityManagementRel, 0)
	outerZoneAuthorityManagementRels := make([]entity.OuterZoneAuthorityManagementRel, 0)
	zones := resolutionGraph.Zones
	for i := 0; i < len(zones); i++ {
		zone := zones[i]
		managementRoles, err := e.roles.ZoneManagementRoles(zone)
		if err != nil {
			return entity.ManagementGraph{}, err
		}
		totalManagementRoles = append(totalManagementRoles, managementRoles...)
		for j := 0; j < len(managementRoles); j++ {
			zoneManagementRels = append(zoneManagementRels, entity.ZoneManagementRel{
				Zone:           zone,
				ManagementRole: managementRoles[j],
			})
		}
		_, authorityRels, outerAuthorityRels := resolutionGraph.GetZoneAuthorityServer(zone)
		for i := 0; i < len(authorityRels); i++ {
			authorityServerSet := authorityRels[i].InnerAuthority
			managementRoles, err := e.roles.AuthorityManagementRoles(zone, authorityServerSet)
			if err != nil {
				return entity.ManagementGraph{}, err
			}
			totalManagementRoles = append(totalManagementRoles, managementRoles...)
			for j := 0; j < len(managementRoles); j++ {
				authorityManagementRel := entity.AuthorityManagementRel{
					Authority:  authorityServerSet,
					Management: managementRoles[j],
				}
				authorityManagementRels = append(authorityManagementRels, authorityManagementRel)
				zoneAuthorityManagementRels = append(zoneAuthorityManagementRels, entity.ZoneAuthorityManagementRel{
					Zone:                   zone,
					AuthorityManagementRel: authorityManagementRel,
				})
			}
		}
		for i := 0; i < len(outerAuthorityRels); i++ {
			outerAuthorityRel := outerAuthorityRels[i]
			authorityServerSet := outerAuthorityRel.OuterAuthority
			managementRoles, err := e.roles.AuthorityManagementRoles(zone, authorityServerSet)
			if err != nil {
				return entity.ManagementGraph{}, err
			}
			var managementGraph = entity.ManagementGraph{}
			totalManagementRoles = append(totalManagementRoles, managementRoles...)
			if !outerAuthorityRel.AuthorityResolutionGraph.IsEmpty() {
				managementGraph, err = e.buildManagementGraph(outerAuthorityRel.AuthorityResolutionGraph.DomainName, outerAuthorityRel.AuthorityResolutionGraph)
				if err != nil {
					return entity.ManagementGraph{}, err
				}
			}
			for j := 0; j < len(managementRoles); j++ {
				authorityManagementRel := entity.AuthorityManagementRel{
					Authority:  authorityServerSet,
					Management: managementRoles[j],
				}
				authorityManagementRels = append(authorityManagementRels, authorityManagementRel)
				outerZoneAuthorityManagementRels = append(outerZoneAuthorityManagementRels, entity.OuterZoneAuthorityManagementRel{
					AuthorityManagementRel:   authorityManagementRel,
					Zone:                     zone,
					AuthorityManagementGraph: managementGraph,
				})
			}
		}
	}

	return entity.ManagementGraph{
		DomainName:                       domainName,
		Zones:                            zones,
		ZoneRels:                         resolutionGraph.ZoneRels,
		AliasZoneRels:                    resolutionGraph.AliasZoneRels,
		ManagementRoles:                  totalManagementRoles,
		ZoneManagementRels:               zoneManagementRels,
		AuthorityManagementRels:          authorityManagementRels,
		AliasZoneManagementRels:          []entity.AliasZoneManagementRel{},
		ZoneAuthorityManagementRels:      zoneAuthorityManagementRels,
		OuterZoneAuthorityManagementRels: outerZoneAuthorityManagementRels,
	}, nil
}

// buildResolutionGraph 构建域名解析图。
// resolutionGraphMap 按"注册域名"缓存已构建的子图，避免循环依赖导致的无限递归。
func (e *Engine) buildResolutionGraph(domainName string, originDomainName string, ignoreRoot bool, resolutionGraphMap *map[string]*entity.ResolutionGraph) (entity.ResolutionGraph, error) {
	registrationDomain := entity.GetRegistrationDomain(domainName)
	domain := entity.NewDomain(registrationDomain)
	zones, zoneRels := domain.GetZones()
	authorityServerSets, authorityRels, outerAuthorityRels, err := e.buildAuthorityServer(zones, ignoreRoot, resolutionGraphMap)
	if err != nil {
		return entity.ResolutionGraph{}, err
	}
	return entity.ResolutionGraph{
		OuterAuthorityRels:  outerAuthorityRels,
		DomainName:          registrationDomain,
		Zones:               zones,
		ZoneRels:            zoneRels,
		AliasZoneRels:       []entity.ZoneAliasRel{},
		AuthorityServerSets: authorityServerSets,
		AuthorityRels:       authorityRels,
	}, nil
}

// buildAuthorityServer 逐区域查询权威服务器并区分域内/域外依赖。
func (e *Engine) buildAuthorityServer(zones []entity.Zone, ignoreRoot bool, resolutionGraphMap *map[string]*entity.ResolutionGraph) ([]entity.AuthorityServerSet, []entity.AuthorityRel, []entity.OuterAuthorityRel, error) {
	var authorityServerSets []entity.AuthorityServerSet
	var authorityRels []entity.AuthorityRel
	var outerAuthorityRels []entity.OuterAuthorityRel
	for i := 0; i < len(zones); i++ {
		zone := zones[i]
		if zone.IsRoot() && ignoreRoot {
			continue
		}
		zoneAuthorityServerSets, err := e.authorities.AuthorityServers(zone.Name)
		if err != nil {
			return nil, nil, nil, err
		}
		authorityServerSets = append(authorityServerSets, zoneAuthorityServerSets...)
		zoneAuthorityRels, zoneOuterAuthorityRels, err := e.buildZoneAuthorityRel(zone, zoneAuthorityServerSets, resolutionGraphMap)
		if err != nil {
			return nil, nil, nil, err
		}
		authorityRels = append(authorityRels, zoneAuthorityRels...)
		outerAuthorityRels = append(outerAuthorityRels, zoneOuterAuthorityRels...)
	}
	return authorityServerSets, authorityRels, outerAuthorityRels, nil
}

// buildZoneAuthorityRel 判断区域权威服务器是否为域内依赖。
// 根区、顶级域的权威服务器视为域内；其余区域中，
// NS 名称位于本区域内（以 ".<zone>" 结尾）为域内，否则为域外（需递归评估 NS 域名自身）。
func (e *Engine) buildZoneAuthorityRel(zone entity.Zone, zoneAuthorityServerSets []entity.AuthorityServerSet, resolutionGraphMap *map[string]*entity.ResolutionGraph) ([]entity.AuthorityRel, []entity.OuterAuthorityRel, error) {
	authorityRels := make([]entity.AuthorityRel, 0)
	outerAuthorityRels := make([]entity.OuterAuthorityRel, 0)
	for i := 0; i < len(zoneAuthorityServerSets); i++ {
		authorityServerSet := zoneAuthorityServerSets[i]
		if zone.IsRoot() || zone.IsTld() || strings.HasSuffix(authorityServerSet.Name, "."+zone.Name) {
			authorityRels = append(authorityRels, entity.AuthorityRel{
				Zone:           zone,
				InnerAuthority: authorityServerSet,
			})
			continue
		}
		var authorityResolutionGraph entity.ResolutionGraph
		var err error
		authoritySetRegistrationName := entity.GetRegistrationDomain(authorityServerSet.Name)
		if value, ok := (*resolutionGraphMap)[authoritySetRegistrationName]; !ok {
			(*resolutionGraphMap)[authoritySetRegistrationName] = &entity.ResolutionGraph{}
			authorityResolutionGraph, err = e.buildResolutionGraph(authoritySetRegistrationName, authoritySetRegistrationName, true, resolutionGraphMap)
			if err != nil {
				return authorityRels, outerAuthorityRels, err
			}
			(*resolutionGraphMap)[authoritySetRegistrationName] = &authorityResolutionGraph
		} else {
			authorityResolutionGraph = *value
			authorityResolutionGraph.DomainName = authoritySetRegistrationName
		}
		outerAuthorityRels = append(outerAuthorityRels, entity.OuterAuthorityRel{
			Zone:                     zone,
			OuterAuthority:           authorityServerSet,
			AuthorityResolutionGraph: authorityResolutionGraph,
		})
	}
	return authorityRels, outerAuthorityRels, nil
}

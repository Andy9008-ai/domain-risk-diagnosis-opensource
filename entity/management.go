package entity

// ManagementRole 表示域名依赖资源的管理角色。
type ManagementRole struct {
	Organization  string        // 机构名称
	Role          RoleType      // 角色类型
	Country       string        // 国家/地区名称（中文）
	CountryCode   string        // 国家/地区代码
	Authoritative Authoritative // 机构权威性
}

// RoleType 角色类型枚举。
type RoleType int

const (
	ROOT_ZONE                 RoleType = iota // 根区管理机构
	ROOT_SERVER_OPERATOR                      // 根服务运营机构
	REGISTRY                                  // 顶级域注册局
	REGISTRAR                                 // 域名注册商
	AUTHORITY_SERVER_OPERATOR                 // 权威服务器运营机构
	REGISTRANT                                // 域名注册组织/机构
	CDN_OPERATOR                              // CDN 服务商
	ISP                                       // 网络运营商
)

// RoleTypeDesc 返回角色类型的中文描述。
func RoleTypeDesc(roleType RoleType) string {
	switch roleType {
	case ROOT_ZONE:
		return "根区管理机构"
	case ROOT_SERVER_OPERATOR:
		return "根服务运营机构"
	case REGISTRY:
		return "顶级域注册局"
	case REGISTRAR:
		return "域名注册商"
	case AUTHORITY_SERVER_OPERATOR:
		return "权威服务器运营商"
	case REGISTRANT:
		return "域名注册人"
	case CDN_OPERATOR:
		return "CDN服务商"
	case ISP:
		return "网络运营商"
	default:
		return ""
	}
}

// GetRoleName 返回管理角色的展示名称。
func (m ManagementRole) GetRoleName() string {
	switch m.Role {
	case ROOT_ZONE:
		return "根区管理机构"
	case ROOT_SERVER_OPERATOR:
		return "根服务器运营商"
	case REGISTRY:
		return "顶级域注册局"
	case REGISTRAR:
		return "注册商"
	case REGISTRANT:
		return "管理机构"
	case AUTHORITY_SERVER_OPERATOR:
		return "权威服务器运营机构"
	case CDN_OPERATOR:
		return "CDN运营商"
	default:
		return "管理机构"
	}
}

// Authoritative 机构权威性。
type Authoritative int

const (
	OFFICIA             Authoritative = iota // 官方性质
	OFFICIA_REL_COMPANY                      // 与官方有关的企业组织
	OPERATOR                                 // 各类运营商
	COMPANY                                  // 注册实体
)

// ZoneManagementRel 区域与区域管理机构的关系。
type ZoneManagementRel struct {
	Zone           Zone
	ManagementRole ManagementRole
}

// AuthorityManagementRel 权威服务器组与运营机构的关系。
type AuthorityManagementRel struct {
	Authority  AuthorityServerSet
	Management ManagementRole
}

// ZoneAuthorityManagementRel 域内权威管理依赖关系。
type ZoneAuthorityManagementRel struct {
	Zone                   Zone
	AuthorityManagementRel AuthorityManagementRel
}

// OuterZoneAuthorityManagementRel 域外权威管理依赖关系（权威服务器自身处于其他域名之下）。
type OuterZoneAuthorityManagementRel struct {
	Zone                     Zone
	AuthorityManagementRel   AuthorityManagementRel
	AuthorityManagementGraph ManagementGraph
}

// AliasZoneManagementRel 别名（如 CDN 域名）与源域名的管理关系。
type AliasZoneManagementRel struct {
	Alias                Zone
	Origin               Zone
	AliasManagementGraph ManagementGraph
}

// ManagementGraph 域名管理依赖关系图。
type ManagementGraph struct {
	DomainName                       string
	Zones                            []Zone
	ZoneRels                         []ZoneRel
	AliasZoneRels                    []ZoneAliasRel
	ManagementRoles                  []ManagementRole
	ZoneManagementRels               []ZoneManagementRel
	AuthorityManagementRels          []AuthorityManagementRel
	AliasZoneManagementRels          []AliasZoneManagementRel
	ZoneAuthorityManagementRels      []ZoneAuthorityManagementRel
	OuterZoneAuthorityManagementRels []OuterZoneAuthorityManagementRel
}

// IsEmpty 判断管理图是否为空。
func (m ManagementGraph) IsEmpty() bool {
	return len(m.ManagementRoles) == 0
}

// GetManagementRolesByZone 返回某个区域的管理机构角色。
func (m ManagementGraph) GetManagementRolesByZone(zone Zone) []ManagementRole {
	var managementRoles []ManagementRole
	for _, zoneManagementRel := range m.ZoneManagementRels {
		if zoneManagementRel.Zone.Name == zone.Name {
			managementRoles = append(managementRoles, zoneManagementRel.ManagementRole)
		}
	}
	return RemoveDuplicateManagement(managementRoles)
}

// GetManagementRolesByAuthorityServer 返回某组权威服务器的运营机构角色。
func (m ManagementGraph) GetManagementRolesByAuthorityServer(authorityServerSet AuthorityServerSet) []ManagementRole {
	var managementRoles []ManagementRole
	for _, authorityManagementRel := range m.AuthorityManagementRels {
		if authorityManagementRel.Authority.Name == authorityServerSet.Name {
			managementRoles = append(managementRoles, authorityManagementRel.Management)
		}
	}
	return RemoveDuplicateManagement(managementRoles)
}

// GetSubManagementGraphByAuthorityServer 返回域外权威服务器自身依赖的管理子图。
func (m ManagementGraph) GetSubManagementGraphByAuthorityServer(authorityServerSet AuthorityServerSet) ManagementGraph {
	for _, authorityManagementRel := range m.OuterZoneAuthorityManagementRels {
		if authorityManagementRel.AuthorityManagementRel.Authority.Name == authorityServerSet.Name &&
			!authorityManagementRel.AuthorityManagementGraph.IsEmpty() {
			return authorityManagementRel.AuthorityManagementGraph
		}
	}
	return ManagementGraph{}
}

// GetAliasManagementGraphByAlias 返回别名域名的管理子图。
func (m ManagementGraph) GetAliasManagementGraphByAlias(aliasZone ZoneAliasRel) ManagementGraph {
	for _, aliasManagementRel := range m.AliasZoneManagementRels {
		if aliasManagementRel.Alias.Name == aliasZone.Alias.Name {
			return aliasManagementRel.AliasManagementGraph
		}
	}
	return ManagementGraph{}
}

// GetAutorityManagementRelByZone 返回某区域的域内/域外权威管理关系。
func (m ManagementGraph) GetAutorityManagementRelByZone(zone Zone) ([]ZoneAuthorityManagementRel, []OuterZoneAuthorityManagementRel) {
	var zoneAuthorityManagementRels []ZoneAuthorityManagementRel
	var outerZoneAuthorityManagementRels []OuterZoneAuthorityManagementRel
	for _, zoneAuthorityManagementRel := range m.ZoneAuthorityManagementRels {
		if zoneAuthorityManagementRel.Zone.Name == zone.Name {
			zoneAuthorityManagementRels = append(zoneAuthorityManagementRels, zoneAuthorityManagementRel)
		}
	}
	for _, outerZoneAuthorityManagementRel := range m.OuterZoneAuthorityManagementRels {
		if outerZoneAuthorityManagementRel.Zone.Name == zone.Name {
			outerZoneAuthorityManagementRels = append(outerZoneAuthorityManagementRels, outerZoneAuthorityManagementRel)
		}
	}
	return zoneAuthorityManagementRels, outerZoneAuthorityManagementRels
}

// RemoveDuplicateManagement 按"机构名+角色"去重管理角色。
func RemoveDuplicateManagement(managementRoles []ManagementRole) []ManagementRole {
	uniqueManagementRoleMap := make(map[string]ManagementRole, 0)
	for _, managementRole := range managementRoles {
		key := managementRole.Organization + "_" + string(rune(managementRole.Role))
		if _, ok := uniqueManagementRoleMap[key]; !ok {
			uniqueManagementRoleMap[key] = managementRole
		}
	}
	uniqueManangementRoles := make([]ManagementRole, 0)
	for _, managementRole := range uniqueManagementRoleMap {
		uniqueManangementRoles = append(uniqueManangementRoles, managementRole)
	}
	return uniqueManangementRoles
}

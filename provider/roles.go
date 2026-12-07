package provider

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strings"

	"domain-risk-diagnosis-opensource/entity"
)

// DefaultRoleProviderOptions DefaultRoleProvider 的构造参数。
type DefaultRoleProviderOptions struct {
	// TLDRolesFile 外部顶级域数据文件，格式同 provider/data/tld_roles.json，
	// 用于覆盖/扩充内置的注册局与权威运营机构数据。
	TLDRolesFile string
	// Registrations 注册商/注册人数据源（如 RDAP 或本地 JSON），可为 nil。
	Registrations RegistrationProvider
}

// DefaultRoleProvider 默认角色提供者：
//   - 根区：IANA；
//   - 顶级域：内置公开数据（可用外部文件覆盖）；
//   - 注册域名：委托给 RegistrationProvider（RDAP / 本地 JSON）。
type DefaultRoleProvider struct {
	tldRoles      map[string]tldEntry
	registrations RegistrationProvider
}

// NewDefaultRoleProvider 创建默认角色提供者。
func NewDefaultRoleProvider(opts DefaultRoleProviderOptions) (*DefaultRoleProvider, error) {
	roles := builtinTLDRoles()
	if opts.TLDRolesFile != "" {
		file, err := os.Open(opts.TLDRolesFile)
		if err != nil {
			return nil, fmt.Errorf("打开顶级域数据文件失败: %w", err)
		}
		defer file.Close()
		var data struct {
			TLDs []tldFileEntry `json:"tlds"`
		}
		if err := json.NewDecoder(file).Decode(&data); err != nil {
			return nil, fmt.Errorf("解析顶级域数据文件失败: %w", err)
		}
		for _, t := range data.TLDs {
			tld := strings.ToLower(strings.TrimSuffix(t.TLD, "."))
			roles[tld] = tldEntry{
				Registry: entity.ManagementRole{
					Organization:  t.Registry.Organization,
					Role:          entity.REGISTRY,
					Country:       t.Registry.Country,
					CountryCode:   t.Registry.CountryCode,
					Authoritative: entity.OFFICIA,
				},
				Tech: entity.ManagementRole{
					Organization:  t.Tech.Organization,
					Role:          entity.AUTHORITY_SERVER_OPERATOR,
					Country:       t.Tech.Country,
					CountryCode:   t.Tech.CountryCode,
					Authoritative: entity.OPERATOR,
				},
			}
		}
	}
	return &DefaultRoleProvider{tldRoles: roles, registrations: opts.Registrations}, nil
}

// rootZoneRole 根区管理机构（IANA，公开事实）。
func rootZoneRole() entity.ManagementRole {
	return entity.ManagementRole{
		Organization:  "IANA",
		Role:          entity.ROOT_ZONE,
		Country:       "美国",
		CountryCode:   "US",
		Authoritative: entity.OFFICIA,
	}
}

// ZoneManagementRoles 实现 RoleProvider。
func (p *DefaultRoleProvider) ZoneManagementRoles(zone entity.Zone) ([]entity.ManagementRole, error) {
	if zone.IsRoot() {
		return []entity.ManagementRole{rootZoneRole()}, nil
	}
	if zone.IsTld() {
		tld := strings.ToLower(strings.TrimSuffix(zone.Name, "."))
		if entry, ok := p.tldRoles[tld]; ok && entry.Registry.Organization != "" {
			return []entity.ManagementRole{entry.Registry}, nil
		}
		return nil, nil
	}
	if p.registrations == nil {
		return nil, nil
	}
	roles, err := p.registrations.Registration(zone.Name)
	if err != nil {
		// 注册信息源偶发失败不应中断整体评估，按"未知"处理。
		log.Printf("查询注册信息失败 %s: %v", zone.Name, err)
		return nil, nil
	}
	return roles, nil
}

// AuthorityManagementRoles 实现 RoleProvider：
//   - 根服务器 → 内置运营机构；
//   - 顶级域权威服务器 → 内置技术运营机构；
//   - 域外权威服务器 → 其 NS 域名所属注册域名的注册人（提升为权威服务器运营机构）。
func (p *DefaultRoleProvider) AuthorityManagementRoles(zone entity.Zone, serverSet entity.AuthorityServerSet) ([]entity.ManagementRole, error) {
	if rootRole, ok := RootServerOperatorRole(serverSet.Name); ok {
		return []entity.ManagementRole{rootRole}, nil
	}
	if zone.IsTld() {
		tld := strings.ToLower(strings.TrimSuffix(zone.Name, "."))
		if entry, ok := p.tldRoles[tld]; ok && entry.Tech.Organization != "" {
			return []entity.ManagementRole{entry.Tech}, nil
		}
		return nil, nil
	}
	registrationDomain := entity.GetRegistrationDomain(serverSet.Name)
	if !strings.Contains(strings.TrimSuffix(registrationDomain, "."), ".") {
		// 注册域名仍然是一级标签（理论上不会发生），避免递归。
		return nil, nil
	}
	roles, err := p.ZoneManagementRoles(entity.Zone{Name: registrationDomain})
	if err != nil {
		return nil, err
	}
	for _, role := range roles {
		if role.Role == entity.REGISTRANT {
			role.Role = entity.AUTHORITY_SERVER_OPERATOR
			role.Authoritative = entity.OPERATOR
			return []entity.ManagementRole{role}, nil
		}
	}
	return []entity.ManagementRole{}, nil
}

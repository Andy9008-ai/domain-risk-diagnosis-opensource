// Package provider 定义域名风险评估所需外部数据的提供者接口及默认实现。
//
// 开源版不依赖任何数据库：默认实现基于公开数据（内置根服务器/顶级域数据、
// 实时 DNS 查询、可选 RDAP）与可注入的本地 JSON 数据源。
package provider

import (
	"domain-risk-diagnosis-opensource/entity"
)

// RoleProvider 提供各区域的管理机构角色。
type RoleProvider interface {
	// ZoneManagementRoles 返回某个区域（zone）的管理机构。
	// zone.Name 形如 "."、"com."、"example.com."。
	// 根区返回根区管理机构，顶级域返回注册局，注册域名返回注册商/注册人。
	ZoneManagementRoles(zone entity.Zone) ([]entity.ManagementRole, error)
	// AuthorityManagementRoles 返回某区域内一组权威服务器的运营机构。
	AuthorityManagementRoles(zone entity.Zone, serverSet entity.AuthorityServerSet) ([]entity.ManagementRole, error)
}

// AuthorityServerProvider 提供各区域的权威服务器集合（含 IP 与归属信息）。
type AuthorityServerProvider interface {
	// AuthorityServers 返回区域（如 "."、"com."、"example.com."）的权威服务器。
	AuthorityServers(zoneName string) ([]entity.AuthorityServerSet, error)
}

// CountryRelationProvider 提供两个国家/地区之间的双边关系类型（0-10）。
// 该值决定"国家冲突概率"：安全系数表见 diagnosis.CountryRelationSafetyValMap。
type CountryRelationProvider interface {
	RelationType(countryA, countryB string) uint16
}

// IPInfo IP 地址归属信息。
type IPInfo struct {
	Country     string // 中文国家名
	CountryCode string
	ISP         string
}

// IPInfoProvider 提供 IP 地址归属查询。
type IPInfoProvider interface {
	Lookup(ip string) (IPInfo, bool)
}

// RegistrationProvider 提供注册域名（如 example.com.）的注册商与注册人角色。
// 返回的角色应包含 REGISTRAR 与/或 REGISTRANT；查不到时返回空切片和 nil 错误。
type RegistrationProvider interface {
	Registration(domain string) ([]entity.ManagementRole, error)
}

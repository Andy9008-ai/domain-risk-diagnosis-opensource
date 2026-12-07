package provider

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"domain-risk-diagnosis-opensource/entity"
)

// StaticRegistrationProvider 从本地 JSON 文件加载注册商/注册人数据，
// 适合离线演示，或由部署者的 WHOIS 数据管道定期导出。
type StaticRegistrationProvider struct {
	roles map[string][]entity.ManagementRole
}

type registrationFile struct {
	Domains []struct {
		Domain string `json:"domain"`
		Roles  []struct {
			Role         string `json:"role"` // registrar / registrant
			Organization string `json:"organization"`
			Country      string `json:"country"`
			CountryCode  string `json:"countryCode"`
		} `json:"roles"`
	} `json:"domains"`
}

// NewStaticRegistrationProviderFromFile 从 JSON 文件创建注册信息提供者。
func NewStaticRegistrationProviderFromFile(path string) (*StaticRegistrationProvider, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取注册信息文件失败: %w", err)
	}
	var file registrationFile
	if err := json.Unmarshal(raw, &file); err != nil {
		return nil, fmt.Errorf("解析注册信息文件失败: %w", err)
	}
	roles := make(map[string][]entity.ManagementRole, len(file.Domains))
	for _, d := range file.Domains {
		list := make([]entity.ManagementRole, 0, len(d.Roles))
		for _, r := range d.Roles {
			var roleType entity.RoleType
			switch strings.ToLower(r.Role) {
			case "registrar":
				roleType = entity.REGISTRAR
			case "registrant":
				roleType = entity.REGISTRANT
			default:
				continue
			}
			list = append(list, entity.ManagementRole{
				Organization:  r.Organization,
				Role:          roleType,
				Country:       r.Country,
				CountryCode:   r.CountryCode,
				Authoritative: entity.COMPANY,
			})
		}
		roles[entity.NewDomain(d.Domain).Name()] = list
	}
	return &StaticRegistrationProvider{roles: roles}, nil
}

// Registration 实现 RegistrationProvider。
func (p *StaticRegistrationProvider) Registration(domain string) ([]entity.ManagementRole, error) {
	return p.roles[entity.NewDomain(domain).Name()], nil
}

package provider

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"domain-risk-diagnosis-opensource/entity"
)

// RDAPRegistrationProvider 通过公开 RDAP 协议（RFC 9083）查询域名注册商与注册人。
// 默认使用 rdap.org 公共引导服务；数据可能因隐私保护而缺失。
type RDAPRegistrationProvider struct {
	Client  *http.Client
	BaseURL string
}

// NewRDAPRegistrationProvider 创建 RDAP 注册信息提供者。
func NewRDAPRegistrationProvider() *RDAPRegistrationProvider {
	return &RDAPRegistrationProvider{
		Client:  &http.Client{Timeout: 10 * time.Second},
		BaseURL: "https://rdap.org/domain/",
	}
}

type rdapEntity struct {
	Roles      []string     `json:"roles"`
	VcardArray []any        `json:"vcardArray"`
	Entities   []rdapEntity `json:"entities"`
}

type rdapDomain struct {
	Entities []rdapEntity `json:"entities"`
}

var twoLetterCode = regexp.MustCompile(`^[A-Za-z]{2}$`)

// Registration 实现 RegistrationProvider。
func (p *RDAPRegistrationProvider) Registration(domain string) ([]entity.ManagementRole, error) {
	url := p.BaseURL + strings.TrimSuffix(strings.ToLower(domain), ".")
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	req.Header.Set("User-Agent", "domain-risk-diagnosis-opensource/1.0")
	resp, err := p.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("RDAP 请求失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("RDAP 请求失败: %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	var data rdapDomain
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, fmt.Errorf("解析 RDAP 响应失败: %w", err)
	}

	var registrar, registrant *entity.ManagementRole
	walkRdapEntities(data.Entities, func(e rdapEntity) {
		for _, role := range e.Roles {
			switch strings.ToLower(role) {
			case "registrar":
				if registrar == nil {
					registrar = rdapEntityToRole(e, entity.REGISTRAR)
				}
			case "registrant":
				if registrant == nil {
					registrant = rdapEntityToRole(e, entity.REGISTRANT)
				}
			}
		}
	})
	roles := make([]entity.ManagementRole, 0, 2)
	if registrant != nil {
		roles = append(roles, *registrant)
	}
	if registrar != nil {
		roles = append(roles, *registrar)
	}
	return roles, nil
}

func walkRdapEntities(entities []rdapEntity, fn func(rdapEntity)) {
	for _, e := range entities {
		fn(e)
		walkRdapEntities(e.Entities, fn)
	}
}

func rdapEntityToRole(e rdapEntity, roleType entity.RoleType) *entity.ManagementRole {
	org := vcardField(e.VcardArray, "fn")
	countryCode := vcardCountryCode(e.VcardArray)
	country := CountryName(countryCode)
	if org == "" && country == "" {
		return nil
	}
	return &entity.ManagementRole{
		Organization:  org,
		Role:          roleType,
		Country:       country,
		CountryCode:   strings.ToUpper(countryCode),
		Authoritative: entity.COMPANY,
	}
}

// vcardField 提取 jCard 中指定字段（如 fn）的文本值。
func vcardField(vcard []any, field string) string {
	entries := vcardEntries(vcard)
	for _, entry := range entries {
		if len(entry) < 4 {
			continue
		}
		name, _ := entry[0].(string)
		if !strings.EqualFold(name, field) {
			continue
		}
		if v, ok := entry[3].(string); ok {
			return v
		}
	}
	return ""
}

// vcardCountryCode 提取 jCard 中 adr 字段的国家代码。
func vcardCountryCode(vcard []any) string {
	entries := vcardEntries(vcard)
	for _, entry := range entries {
		if len(entry) < 4 {
			continue
		}
		name, _ := entry[0].(string)
		if !strings.EqualFold(name, "adr") {
			continue
		}
		for _, component := range entry[3:] {
			if code := findTwoLetterCode(component); code != "" {
				return code
			}
		}
	}
	return ""
}

func vcardEntries(vcard []any) [][]any {
	if len(vcard) < 2 {
		return nil
	}
	raw, ok := vcard[1].([]any)
	if !ok {
		return nil
	}
	entries := make([][]any, 0, len(raw))
	for _, item := range raw {
		if entry, ok := item.([]any); ok {
			entries = append(entries, entry)
		}
	}
	return entries
}

func findTwoLetterCode(v any) string {
	switch value := v.(type) {
	case string:
		if twoLetterCode.MatchString(value) {
			return strings.ToUpper(value)
		}
	case []any:
		for _, item := range value {
			if code := findTwoLetterCode(item); code != "" {
				return code
			}
		}
	case map[string]any:
		if s, ok := value["value"].(string); ok && twoLetterCode.MatchString(s) {
			return strings.ToUpper(s)
		}
	}
	return ""
}

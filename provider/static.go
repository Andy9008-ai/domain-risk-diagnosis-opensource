package provider

import (
	_ "embed"
	"encoding/json"
	"sort"
	"strings"
	"sync"

	"domain-risk-diagnosis-opensource/entity"
)

//go:embed data/root_servers.json
var rootServersRaw []byte

//go:embed data/tld_roles.json
var tldRolesRaw []byte

//go:embed data/countries.json
var countriesRaw []byte

type rootServerEntry struct {
	Name        string `json:"name"`
	IPv4        string `json:"ipv4"`
	IPv6        string `json:"ipv6"`
	Operator    string `json:"operator"`
	Country     string `json:"country"`
	CountryCode string `json:"countryCode"`
	ISP         string `json:"isp"`
}

type tldFileEntry struct {
	TLD      string          `json:"tld"`
	Registry roleFileContent `json:"registry"`
	Tech     roleFileContent `json:"tech"`
}

type roleFileContent struct {
	Organization string `json:"organization"`
	Country      string `json:"country"`
	CountryCode  string `json:"countryCode"`
}

type tldEntry struct {
	Registry entity.ManagementRole
	Tech     entity.ManagementRole
}

type countryEntry struct {
	Code   string `json:"code"`
	NameCn string `json:"nameCn"`
	NameEn string `json:"nameEn"`
}

// Country 国家/地区信息。
type Country struct {
	Code   string
	NameCn string
	NameEn string
}

var (
	rootOnce      sync.Once
	rootSets      []entity.AuthorityServerSet
	rootOperators map[string]entity.ManagementRole
	rootLoadErr   error

	tldOnce  sync.Once
	tldRoles map[string]tldEntry

	countryOnce  sync.Once
	countryByKey map[string]Country // 以代码/中文名/英文名大写为键
)

func loadRootServers() {
	var file struct {
		Servers []rootServerEntry `json:"servers"`
	}
	if err := json.Unmarshal(rootServersRaw, &file); err != nil {
		rootLoadErr = err
		return
	}
	rootOperators = make(map[string]entity.ManagementRole, len(file.Servers))
	for _, s := range file.Servers {
		name := entity.NewDomain(s.Name).Name()
		set := entity.AuthorityServerSet{Name: name}
		if s.IPv4 != "" {
			set.Servers = append(set.Servers, entity.AuthorityServer{
				Name: name, IPv4: s.IPv4, IPType: "ipv4",
				Isp: s.ISP, Country: s.Country, CountryCode: s.CountryCode,
			})
		}
		if s.IPv6 != "" {
			set.Servers = append(set.Servers, entity.AuthorityServer{
				Name: name, IPv6: s.IPv6, IPType: "ipv6",
				Isp: s.ISP, Country: s.Country, CountryCode: s.CountryCode,
			})
		}
		rootSets = append(rootSets, set)
		rootOperators[name] = entity.ManagementRole{
			Organization:  s.Operator,
			Role:          entity.ROOT_SERVER_OPERATOR,
			Country:       s.Country,
			CountryCode:   s.CountryCode,
			Authoritative: entity.OFFICIA_REL_COMPANY,
		}
	}
}

// BuiltinRootServerSets 返回 13 个根服务器的公开数据（副本）。
func BuiltinRootServerSets() ([]entity.AuthorityServerSet, error) {
	rootOnce.Do(loadRootServers)
	if rootLoadErr != nil {
		return nil, rootLoadErr
	}
	out := make([]entity.AuthorityServerSet, len(rootSets))
	copy(out, rootSets)
	return out, nil
}

// RootServerOperatorRole 返回根服务器的运营机构角色。
func RootServerOperatorRole(nsName string) (entity.ManagementRole, bool) {
	rootOnce.Do(loadRootServers)
	role, ok := rootOperators[entity.NewDomain(nsName).Name()]
	return role, ok
}

func loadBuiltinTLDRoles() {
	tldRoles = make(map[string]tldEntry)
	var file struct {
		TLDs []tldFileEntry `json:"tlds"`
	}
	if err := json.Unmarshal(tldRolesRaw, &file); err != nil {
		return
	}
	for _, t := range file.TLDs {
		tld := strings.ToLower(strings.TrimSuffix(t.TLD, "."))
		tldRoles[tld] = tldEntry{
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

func builtinTLDRoles() map[string]tldEntry {
	tldOnce.Do(loadBuiltinTLDRoles)
	out := make(map[string]tldEntry, len(tldRoles))
	for k, v := range tldRoles {
		out[k] = v
	}
	return out
}

func loadCountries() {
	countryByKey = make(map[string]Country)
	var file struct {
		Countries []countryEntry `json:"countries"`
	}
	if err := json.Unmarshal(countriesRaw, &file); err != nil {
		return
	}
	for _, c := range file.Countries {
		country := Country{Code: c.Code, NameCn: c.NameCn, NameEn: c.NameEn}
		countryByKey[strings.ToUpper(c.Code)] = country
		countryByKey[c.NameCn] = country
		countryByKey[strings.ToUpper(c.NameEn)] = country
	}
}

// LookupCountryByCode 按国家代码查询国家信息。
func LookupCountryByCode(code string) (Country, bool) {
	countryOnce.Do(loadCountries)
	c, ok := countryByKey[strings.ToUpper(code)]
	return c, ok
}

// LookupCountryByName 按中文名或英文名查询国家信息。
func LookupCountryByName(name string) (Country, bool) {
	countryOnce.Do(loadCountries)
	c, ok := countryByKey[strings.ToUpper(name)]
	return c, ok
}

// CountryName 返回国家代码对应的中文名；未知时原样返回代码。
func CountryName(code string) string {
	if code == "" {
		return ""
	}
	if c, ok := LookupCountryByCode(code); ok {
		return c.NameCn
	}
	return code
}

// CountryCodes 返回内置对照表中的全部国家代码（升序）。
func CountryCodes() []string {
	countryOnce.Do(loadCountries)
	codes := make([]string, 0, len(countryByKey))
	seen := make(map[string]bool)
	for _, c := range countryByKey {
		if c.Code != "" && !seen[c.Code] {
			seen[c.Code] = true
			codes = append(codes, c.Code)
		}
	}
	sort.Strings(codes)
	return codes
}

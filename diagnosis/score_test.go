package diagnosis

import (
	"testing"

	"domain-risk-diagnosis-opensource/entity"
)

// ---------- 测试桩 ----------

type fakeRoles struct {
	zoneRoles map[string][]entity.ManagementRole
	rootRoles map[string]entity.ManagementRole
}

func (f *fakeRoles) ZoneManagementRoles(zone entity.Zone) ([]entity.ManagementRole, error) {
	return f.zoneRoles[zone.Name], nil
}

func (f *fakeRoles) AuthorityManagementRoles(zone entity.Zone, serverSet entity.AuthorityServerSet) ([]entity.ManagementRole, error) {
	if role, ok := f.rootRoles[serverSet.Name]; ok {
		return []entity.ManagementRole{role}, nil
	}
	return f.zoneRoles[serverSet.Name+"|operator"], nil
}

type fakeAuthorities struct {
	sets map[string][]entity.AuthorityServerSet
}

func (f *fakeAuthorities) AuthorityServers(zoneName string) ([]entity.AuthorityServerSet, error) {
	return f.sets[zoneName], nil
}

type fakeRelations map[string]uint16

func (f fakeRelations) RelationType(a, b string) uint16 {
	return f[a+"|"+b]
}

func role(org string, roleType entity.RoleType, country, code string) entity.ManagementRole {
	return entity.ManagementRole{Organization: org, Role: roleType, Country: country, CountryCode: code}
}

func serverSet(name, ip, country, code string) entity.AuthorityServerSet {
	return entity.AuthorityServerSet{
		Name: name,
		Servers: []entity.AuthorityServer{
			{Name: name, IPv4: ip, IPType: "ipv4", Country: country, CountryCode: code},
		},
	}
}

func newTestEngine(t *testing.T, roles *fakeRoles, authorities *fakeAuthorities, relations fakeRelations) *Engine {
	t.Helper()
	engine, err := New(Config{
		Roles:            roles,
		Authorities:      authorities,
		CountryRelations: relations,
		ReferenceCountry: "中国",
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	return engine
}

// domesticRoles 全部依赖在国内的 example.cn 测试数据。
func domesticRoles() *fakeRoles {
	return &fakeRoles{
		zoneRoles: map[string][]entity.ManagementRole{
			".": {role("IANA", entity.ROOT_ZONE, "美国", "US")},
			"cn.": {
				role("CNNIC", entity.REGISTRY, "中国", "CN"),
			},
			"example.cn.": {
				role("Example Registrant", entity.REGISTRANT, "中国", "CN"),
				role("Example Registrar", entity.REGISTRAR, "中国", "CN"),
			},
			"cnns.cn.|operator":    {role("CNNIC", entity.AUTHORITY_SERVER_OPERATOR, "中国", "CN")},
			"example.cn.|operator": {role("Example DNS", entity.AUTHORITY_SERVER_OPERATOR, "中国", "CN")},
		},
	}
}

func domesticAuthorities() *fakeAuthorities {
	return &fakeAuthorities{
		sets: map[string][]entity.AuthorityServerSet{
			".": {serverSet("a.root-servers.net.", "198.41.0.4", "美国", "US")},
			"cn.": {
				serverSet("a.dns.cn.", "203.119.25.1", "中国", "CN"),
				serverSet("b.dns.cn.", "203.119.26.1", "中国", "CN"),
			},
			"example.cn.": {
				serverSet("cnns.cn.", "203.119.29.1", "中国", "CN"),
			},
		},
	}
}

// ---------- 评分模型测试 ----------

func TestAssessScoreDomestic(t *testing.T) {
	engine := newTestEngine(t, domesticRoles(), domesticAuthorities(), fakeRelations{})
	result, err := engine.AssessScore("example.cn")
	if err != nil {
		t.Fatalf("AssessScore() error = %v", err)
	}
	if result.Score != 0 {
		t.Fatalf("国内依赖域名风险分应为 0，实际 %v", result.Score)
	}
	if result.RiskLevel != entity.RISK_LEVEL_NONE {
		t.Fatalf("国内依赖域名应无风险，实际等级 %d", result.RiskLevel)
	}
}

func TestAssessScoreAllForeign(t *testing.T) {
	roles := &fakeRoles{
		zoneRoles: map[string][]entity.ManagementRole{
			".": {role("IANA", entity.ROOT_ZONE, "美国", "US")},
			"com.": {
				role("Verisign", entity.REGISTRY, "美国", "US"),
			},
			"example.com.": {
				role("Example Registrant", entity.REGISTRANT, "德国", "DE"),
				role("Example Registrar", entity.REGISTRAR, "美国", "US"),
			},
			"a.gtld-servers.net.|operator": {role("Verisign", entity.AUTHORITY_SERVER_OPERATOR, "美国", "US")},
			"ns1.example.com.|operator":    {role("Example DNS", entity.AUTHORITY_SERVER_OPERATOR, "美国", "US")},
		},
	}
	authorities := &fakeAuthorities{
		sets: map[string][]entity.AuthorityServerSet{
			".": {serverSet("a.root-servers.net.", "198.41.0.4", "美国", "US")},
			"com.": {
				serverSet("a.gtld-servers.net.", "192.5.6.30", "美国", "US"),
			},
			"example.com.": {
				serverSet("ns1.example.com.", "192.0.2.1", "美国", "US"),
			},
		},
	}
	// 注册人(归属国)=德国，注册/权威/运营商依赖均为美国（关系未知 → 冲突概率 0.9）。
	// 顶级域节点风险 = 0.3×(0.7×0.9+0.3×0.9) = 0.27
	// 域名自身节点风险 = 0.53×0.9+0.31×0.9+0.16×0.9 = 0.9
	// 路径风险 = 1-(1-0.27)×(1-0.9) = 0.927 → 92.70
	engine := newTestEngine(t, roles, authorities, fakeRelations{})
	result, err := engine.AssessScore("example.com")
	if err != nil {
		t.Fatalf("AssessScore() error = %v", err)
	}
	if result.Score < 90 {
		t.Fatalf("全境外依赖风险分应接近 92.7，实际 %v", result.Score)
	}
	if result.RiskLevel != entity.RISK_LEVEL_VERY_HIGH {
		t.Fatalf("全境外依赖应为重大风险，实际等级 %d", result.RiskLevel)
	}
}

func TestCountryConflictProbability(t *testing.T) {
	engine := newTestEngine(t, domesticRoles(), domesticAuthorities(), fakeRelations{
		"美国|中国": 4, // 安全系数 0.8 → 冲突 0.2
	})
	cases := []struct {
		rely, owner string
		want        float64
	}{
		{"中国", "中国", 0.0},
		{"香港(中国)", "中国", 0.0},
		{"", "中国", 0.5},
		{"美国", "中国", 0.2},
		{"英国", "中国", 0.9}, // 未配置类型 0 → 0.9
	}
	for _, c := range cases {
		got := engine.countryConflictProbability(c.rely, c.owner)
		if diff := got - c.want; diff > 1e-9 || diff < -1e-9 {
			t.Errorf("countryConflictProbability(%q,%q) = %v, want %v", c.rely, c.owner, got, c.want)
		}
	}
}

func TestCheckCountryRisk(t *testing.T) {
	engine := newTestEngine(t, domesticRoles(), domesticAuthorities(), fakeRelations{
		"美国|中国": 4,
	})
	if got := engine.checkCountryRisk("中国", "美国"); got != entity.RISK_STATUS_EXISTS {
		t.Errorf("关系类型 4 应判定存在风险，实际 %d", got)
	}
	if got := engine.checkCountryRisk("中国", "香港(中国)"); got != entity.RISK_STATUS_NOT_EXISTS {
		t.Errorf("同一治理区域应无风险，实际 %d", got)
	}
	if got := engine.checkCountryRisk("", "美国"); got != entity.RISK_STATUS_UNKNOWN {
		t.Errorf("归属国未知应返回未知，实际 %d", got)
	}
}

func TestGetRegistrationDomain(t *testing.T) {
	cases := map[string]string{
		"www.example.com.":      "example.com.",
		"a.b.example.com.cn.":   "example.com.cn.",
		"example.com.cn.":       "example.com.cn.",
		"foo.bar.gov.cn.":       "bar.gov.cn.", // gov.cn 为公共二级后缀，bar.gov.cn 才是注册域名
		"test.hk.":              "test.hk.",
		"www.test.com.hk.":      "test.com.hk.",
		"deep.sub.test.com.hk.": "test.com.hk.",
		"com.":                  "com.",
	}
	for input, want := range cases {
		if got := entity.GetRegistrationDomain(input); got != want {
			t.Errorf("GetRegistrationDomain(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestTreeMedianAggregation(t *testing.T) {
	// 构造两条路径：一条全国内(0)，一条全境外(0.9)，中位数应为两者平均。
	roles := &fakeRoles{
		zoneRoles: map[string][]entity.ManagementRole{
			".": {role("IANA", entity.ROOT_ZONE, "美国", "US")},
			"cn.": {
				role("CNNIC", entity.REGISTRY, "中国", "CN"),
			},
			"example.cn.": {
				role("Example Registrant", entity.REGISTRANT, "中国", "CN"),
				role("Example Registrar", entity.REGISTRAR, "中国", "CN"),
			},
			"ns-cn.cn.|operator":         {role("CNNIC", entity.AUTHORITY_SERVER_OPERATOR, "中国", "CN")},
			"ns-us.example.cn.|operator": {role("Foreign DNS", entity.AUTHORITY_SERVER_OPERATOR, "美国", "US")},
		},
	}
	authorities := &fakeAuthorities{
		sets: map[string][]entity.AuthorityServerSet{
			".": {serverSet("a.root-servers.net.", "198.41.0.4", "美国", "US")},
			"cn.": {
				serverSet("a.dns.cn.", "203.119.25.1", "中国", "CN"),
			},
			"example.cn.": {
				serverSet("ns-cn.cn.", "203.119.29.1", "中国", "CN"),
				serverSet("ns-us.example.cn.", "192.0.2.9", "美国", "US"),
			},
		},
	}
	engine := newTestEngine(t, roles, authorities, fakeRelations{})
	result, err := engine.AssessScore("example.cn")
	if err != nil {
		t.Fatalf("AssessScore() error = %v", err)
	}
	// 两条叶子路径：国内 0；境外节点只含权威运营机构(0.9)+ISP(0.9)：
	// 0.53*0(注册商国内) + 0.31*0.9 + 0.16*0.9 = 0.423 → 路径风险 0.423
	// 中位数 = (0+0.423)/2 = 0.2115 → 21.15 → 一般风险（<=50）
	if result.Score <= 15 || result.Score > 30 {
		t.Fatalf("混合路径风险分应在 20 附近，实际 %v", result.Score)
	}
	if result.RiskLevel != entity.RISK_LEVEL_MID {
		t.Fatalf("混合路径应为一般风险，实际等级 %d", result.RiskLevel)
	}
}

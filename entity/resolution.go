package entity

// AuthorityServer 单台权威服务器（含 IP 归属信息）。
type AuthorityServer struct {
	Name        string
	IPv4        string
	IPv6        string
	IPType      string // ipv4 / ipv6
	Isp         string
	Country     string
	CountryCode string
}

// AuthorityServerSet 一组共同提供某区域解析服务的权威服务器（如 a.gtld-servers.net）。
type AuthorityServerSet struct {
	Name    string
	Servers []AuthorityServer
}

// GetIPAddress 返回权威服务器组的 IPv4/IPv6 地址列表。
func (a AuthorityServerSet) GetIPAddress() ([]string, []string) {
	ipv4s := make([]string, 0)
	ipv6s := make([]string, 0)
	for _, authorityServer := range a.Servers {
		if authorityServer.IPType == "ipv4" {
			ipv4s = append(ipv4s, authorityServer.IPv4)
		} else if authorityServer.IPType == "ipv6" {
			ipv6s = append(ipv6s, authorityServer.IPv6)
		}
	}
	return ipv4s, ipv6s
}

// RelyDomain 域名在解析链路上依赖的其他注册域名（如 NS 域名、CDN 域名）。
type RelyDomain struct {
	RelyDomainName        string
	SourceDomain          string
	RelyType              int
	DomainResolutionGraph ResolutionGraph
	DomainManagementGraph ManagementGraph
}

const (
	RELY_TYPE_AUTHORITY = 1 // 依赖域名为权威服务器所在的注册域名
	RELY_TYPE_ALIAS     = 2 // 依赖域名为别名域名（如 CDN 加速域名）
)

// ZoneAliasRel 区域别名依赖关系。
type ZoneAliasRel struct {
	Origin               Zone
	Alias                Zone
	AliasResolutionGraph ResolutionGraph
}

// AuthorityRel 域内权威依赖关系。
type AuthorityRel struct {
	Zone           Zone
	InnerAuthority AuthorityServerSet
}

// OuterAuthorityRel 域外权威依赖关系：权威服务器位于其它注册域名之下。
type OuterAuthorityRel struct {
	Zone                     Zone
	OuterAuthority           AuthorityServerSet
	AuthorityResolutionGraph ResolutionGraph
}

// ResolutionGraph 域名解析依赖关系图。
type ResolutionGraph struct {
	DomainName          string
	Zones               []Zone
	ZoneRels            []ZoneRel
	AliasZoneRels       []ZoneAliasRel
	AuthorityServerSets []AuthorityServerSet
	AuthorityRels       []AuthorityRel
	OuterAuthorityRels  []OuterAuthorityRel
}

// GetZoneAuthorityServer 返回某区域的权威服务器集合与域内/域外依赖关系。
func (r ResolutionGraph) GetZoneAuthorityServer(zone Zone) ([]AuthorityServerSet, []AuthorityRel, []OuterAuthorityRel) {
	authorityServerSets := make([]AuthorityServerSet, 0)
	authorityRels := make([]AuthorityRel, 0)
	outerAuthorityRels := make([]OuterAuthorityRel, 0)
	for i := 0; i < len(r.AuthorityRels); i++ {
		if r.AuthorityRels[i].Zone.Name == zone.Name {
			authorityServerSets = append(authorityServerSets, r.AuthorityRels[i].InnerAuthority)
			authorityRels = append(authorityRels, r.AuthorityRels[i])
		}
	}
	for i := 0; i < len(r.OuterAuthorityRels); i++ {
		if r.OuterAuthorityRels[i].Zone.Name == zone.Name {
			authorityServerSets = append(authorityServerSets, r.OuterAuthorityRels[i].OuterAuthority)
			outerAuthorityRels = append(outerAuthorityRels, r.OuterAuthorityRels[i])
		}
	}
	return authorityServerSets, authorityRels, outerAuthorityRels
}

// IsEmpty 判断解析图是否为空。
func (r ResolutionGraph) IsEmpty() bool {
	return len(r.Zones) == 0
}

// ResolutionTree 解析依赖树。树上的每条根-叶路径代表一条完整的解析依赖链路。
type ResolutionTree struct {
	FirstNode *ResolutionPathNode
	TreeNodes []*ResolutionPathNode
	EndNodes  []*ResolutionPathNode
}

// ResolutionPathNode 解析依赖树节点，对应某区域上的一组权威服务器。
type ResolutionPathNode struct {
	ServerNode             AuthorityServer
	RelatedManagementRoles []ManagementRole
	Zone                   Zone
	IsVirtual              bool
	ChildNodes             []*ResolutionPathNode
}

// AddNode 把新节点挂到当前所有叶子节点之下，并刷新叶子列表。
func (r *ResolutionTree) AddNode(node *ResolutionPathNode) {
	if len(r.EndNodes) > 0 {
		for _, endNode := range r.EndNodes {
			endNode.ChildNodes = append(endNode.ChildNodes, node)
		}
	}
	r.TreeNodes = append(r.TreeNodes, node)
}

// AddSubTree 把一棵子树挂到当前所有叶子节点之下。
func (r *ResolutionTree) AddSubTree(tree *ResolutionTree) {
	r.TreeNodes = append(r.TreeNodes, tree.TreeNodes...)
	if len(r.EndNodes) > 0 {
		for _, endNode := range r.EndNodes {
			endNode.ChildNodes = append(endNode.ChildNodes, tree.FirstNode)
		}
	}
}

// UpdateEndNodes 重新计算叶子节点集合。
func (r *ResolutionTree) UpdateEndNodes() {
	newEndNodes := make([]*ResolutionPathNode, 0)
	for _, node := range r.TreeNodes {
		if len(node.ChildNodes) == 0 {
			newEndNodes = append(newEndNodes, node)
		}
	}
	r.EndNodes = newEndNodes
}

// NewEmptyResolutionTree 创建带虚拟根节点的空解析树。
func NewEmptyResolutionTree() ResolutionTree {
	firstNode := ResolutionPathNode{IsVirtual: true}
	return ResolutionTree{
		FirstNode: &firstNode,
		TreeNodes: []*ResolutionPathNode{&firstNode},
		EndNodes:  []*ResolutionPathNode{&firstNode},
	}
}

// DomainRiskContext 管理风险检查的上下文，用于避免依赖域名环路的重复评估。
type DomainRiskContext struct {
	resolveDomainMap map[string]bool
}

// DomainResolved 判断依赖域名是否已被评估过。
func (d *DomainRiskContext) DomainResolved(domainName string) bool {
	if d.resolveDomainMap == nil {
		return false
	}
	_, ok := d.resolveDomainMap[domainName]
	return ok
}

// AddDomain 记录已评估的依赖域名。
func (d *DomainRiskContext) AddDomain(domainName string) {
	if d.resolveDomainMap == nil {
		d.resolveDomainMap = make(map[string]bool)
	}
	d.resolveDomainMap[domainName] = true
}

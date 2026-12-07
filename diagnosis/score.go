package diagnosis

import (
	"fmt"
	"sort"
	"strconv"

	"domain-risk-diagnosis-opensource/entity"
)

// CountryRelationSafetyValMap 国家关系类型 → 资源依赖安全系数。
// 冲突概率 = 1 - 安全系数；关系类型 0（未知）的安全系数为 0.1。
// 该表与评分公式一同构成公开的评估方法核心参数。
var CountryRelationSafetyValMap = map[uint16]float64{
	1:  1.0,
	2:  0.9,
	3:  0.85,
	4:  0.8,
	5:  0.5,
	6:  0.4,
	7:  0.3,
	8:  0.3,
	9:  0.0,
	10: 0.0,
	0:  0.1,
}

// chinaRegionsMap 视为同一治理区域的国家/地区集合（相互间冲突概率为 0）。
var chinaRegionsMap = map[string]bool{
	"中国":     true,
	"香港(中国)": true,
	"澳门(中国)": true,
	"台湾(中国)": true,
}

// 解析树节点风险权重（公开的模型参数）。
const (
	// 顶级域自身评估：根节点（根区可以被根管理机构删除，无网络运营商维度）
	weightRootNode = 0.9
	// 根节点内部的注册/权威风险配比
	weightRegistrationInRoot = 0.7
	weightAuthorityInRoot    = 0.3
	// 顶级域自身节点（只有权威运营机构与网络运营商存在国家冲突风险）
	weightTldAuthority = 0.6
	weightTldIsp       = 0.4
	// 注册域名依赖顶级域节点（普遍性风险，权重下调）
	weightTldDependency = 0.3
	// 注册域名依赖的中间节点（非直接依赖资源，权重下调）
	weightIntermediateNode = 0.7
	// 注册域名自身节点：注册、权威、网络运营商三维配比
	weightEndRegistration = 0.53
	weightEndAuthority    = 0.31
	weightEndIsp          = 0.16
)

// countryConflictProbability 计算"依赖资源国 relyCountry 相对域名归属国 ownerCountry"的冲突概率。
// 依赖资源国未知 → 0.5；同国/同一治理区域 → 0；否则按关系类型查安全系数表。
func (e *Engine) countryConflictProbability(relyCountry, ownerCountry string) float64 {
	if relyCountry == "" {
		// 依赖资源的国家未知，按 0.5 的冲突概率处理（原系统约定）。
		return 0.5
	}
	if relyCountry == ownerCountry {
		return 0.0
	}
	if chinaRegionsMap[ownerCountry] && chinaRegionsMap[relyCountry] {
		return 0.0
	}
	relationType := uint16(0)
	if e.relations != nil {
		relationType = e.relations.RelationType(relyCountry, ownerCountry)
	}
	safety, ok := CountryRelationSafetyValMap[relationType]
	if !ok {
		safety = CountryRelationSafetyValMap[0]
	}
	return 1 - safety
}

// checkCountryRisk 判断某依赖国家相对归属国是否存在冲突风险：冲突概率 > 0.1 即存在风险。
func (e *Engine) checkCountryRisk(ownerCountry, country string) int {
	if ownerCountry == "" || country == "" {
		return entity.RISK_STATUS_UNKNOWN
	}
	if e.countryConflictProbability(country, ownerCountry) <= 0.1 {
		return entity.RISK_STATUS_NOT_EXISTS
	}
	return entity.RISK_STATUS_EXISTS
}

// checkIsDomestic 判断依赖资源是否与域名归属国同属一国/同一治理区域。
func checkIsDomestic(relyCountry, ownerCountry string) bool {
	if relyCountry == "" {
		return false
	}
	if relyCountry == ownerCountry {
		return true
	}
	if ownerCountry == "香港(中国)" || ownerCountry == "澳门(中国)" || ownerCountry == "台湾(中国)" {
		if relyCountry == "中国" {
			return true
		}
	}
	return false
}

// protected 保全判定（默认为空实现，由部署方通过 Config.Protection 注入）。
func (e *Engine) protected(role entity.RoleType, sourceDomainNode bool) bool {
	if e.protection == nil {
		return false
	}
	return e.protection(role, sourceDomainNode)
}

// checkManagementRiskLevel 计算域名管理风险等级（对应原系统的域名风险评分入口）。
//
// 步骤：
//  1. 由解析图与管理图构建解析依赖树；
//  2. 确定域名归属国：顶级域取注册局国家，普通域名取注册人国家，
//     均未配置时使用评估基准国；
//  3. 深度遍历解析树，每条根-叶路径的节点风险按 (1-Π(1-risk_i)) 聚合；
//  4. 所有叶子路径风险的中位数 × 100 作为域名风险分。
func (e *Engine) checkManagementRiskLevel(domainName string, resolutionGraph entity.ResolutionGraph, managementGraph entity.ManagementGraph) (entity.RiskResult, error) {
	riskResult := entity.RiskResult{RiskScore: -1, RiskLevel: entity.RISK_LEVEL_UNKNOWN, RiskDesc: "未知"}
	resolutionTree, err := e.buildResolutionTree(resolutionGraph, managementGraph)
	if err != nil {
		return riskResult, err
	}
	isCheckTld := entity.IsTld(domainName)
	domainCountry := e.referenceCountry
	if isCheckTld {
		domainCountry = ""
	}
	if len(managementGraph.Zones) > 0 {
		managementRoles := managementGraph.GetManagementRolesByZone(managementGraph.Zones[len(managementGraph.Zones)-1])
		for _, managementRole := range managementRoles {
			if isCheckTld && managementRole.Role == entity.REGISTRY {
				if managementRole.Country != "" {
					domainCountry = managementRole.Country
				}
			} else if !isCheckTld && managementRole.Role == entity.REGISTRANT {
				if managementRole.Country != "" {
					domainCountry = managementRole.Country
				}
			}
		}
	}
	e.calculateDomainRiskScore(domainCountry, resolutionTree, &riskResult, isCheckTld)
	return riskResult, nil
}

// calculateDomainRiskScore 遍历解析树并给出最终风险分与等级。
func (e *Engine) calculateDomainRiskScore(ownerCountry string, resolutionTree *entity.ResolutionTree, riskResult *entity.RiskResult, isCheckTld bool) {
	if ownerCountry == "" {
		riskResult.RiskLevel = entity.RISK_LEVEL_UNKNOWN
		riskResult.RiskDesc = entity.RiskLevelDesc(riskResult.RiskLevel)
		return
	}
	if resolutionTree.FirstNode == nil {
		return
	}
	riskScoreList := make([]float64, 0)
	e.deepSearchResolutionTree(ownerCountry, resolutionTree.FirstNode, 1.0, &riskScoreList, &map[*entity.ResolutionPathNode]float64{}, isCheckTld)
	sort.Float64s(riskScoreList)
	n := len(riskScoreList)
	domainResolutionRiskProbability := 0.0
	if n > 0 {
		if n%2 == 1 {
			domainResolutionRiskProbability = riskScoreList[n/2]
		} else {
			domainResolutionRiskProbability = (riskScoreList[n/2-1] + riskScoreList[n/2]) / 2
		}
	}
	domainResolutionRiskProbability, _ = strconv.ParseFloat(fmt.Sprintf("%.2f", domainResolutionRiskProbability*100), 64)
	riskResult.RiskScore = domainResolutionRiskProbability

	switch {
	case domainResolutionRiskProbability <= 10:
		riskResult.RiskLevel = entity.RISK_LEVEL_NONE
	case domainResolutionRiskProbability <= 20:
		riskResult.RiskLevel = entity.RISK_LEVEL_LOW
	case domainResolutionRiskProbability <= 50:
		riskResult.RiskLevel = entity.RISK_LEVEL_MID
	case domainResolutionRiskProbability <= 80:
		riskResult.RiskLevel = entity.RISK_LEVEL_HIGH
	default:
		riskResult.RiskLevel = entity.RISK_LEVEL_VERY_HIGH
	}
	riskResult.RiskDesc = entity.RiskLevelDesc(riskResult.RiskLevel)
}

// deepSearchResolutionTree 深度优先遍历解析树。
// preOrderScore 表示"路径上全部节点均无风险"的联合概率 Π(1-risk_i)；
// 到叶子节点后，路径风险 = 1 - preOrderScore。
func (e *Engine) deepSearchResolutionTree(ownerCountry string, firstNode *entity.ResolutionPathNode, preOrderScore float64, scoreList *[]float64, nodeMap *map[*entity.ResolutionPathNode]float64, isCheckTld bool) {
	childs := firstNode.ChildNodes
	if len(childs) == 0 {
		*scoreList = append(*scoreList, 1-preOrderScore)
		return
	}
	for _, child := range childs {
		var nodeRiskScore float64
		if value, ok := (*nodeMap)[child]; ok {
			nodeRiskScore = value
		} else {
			nodeRiskScore = e.nodeRiskProbability(ownerCountry, child, isCheckTld)
			(*nodeMap)[child] = nodeRiskScore
		}
		e.deepSearchResolutionTree(ownerCountry, child, preOrderScore*(1-nodeRiskScore), scoreList, nodeMap, isCheckTld)
	}
}

// nodeRiskProbability 计算单个解析节点的风险概率。
//
// 节点风险由节点相关管理角色的国家冲突概率加权得到：
//   - 注册风险：根区机构/注册局/注册商；
//   - 权威风险：根服务器运营机构/权威服务器运营机构；
//   - ISP 风险：节点服务器所在地网络运营商。
//
// 不同层级节点按其对域名存续的影响程度采用不同权重（见 weight* 常量）。
func (e *Engine) nodeRiskProbability(ownerCountry string, node *entity.ResolutionPathNode, isCheckTld bool) float64 {
	if node.IsVirtual {
		return 0.0
	}
	// 评估对象不是顶级域时，普通域名的存续风险不考虑根节点（根风险具有普遍性）。
	if node.Zone.IsRoot() && !isCheckTld {
		return 0.0
	}

	registrationRiskProbability := 0.0
	authorityRiskProbability := 0.0
	for _, role := range node.RelatedManagementRoles {
		riskProbability := e.countryConflictProbability(role.Country, ownerCountry)
		switch role.Role {
		case entity.ROOT_ZONE, entity.REGISTRY, entity.REGISTRAR:
			registrationRiskProbability = riskProbability
		case entity.ROOT_SERVER_OPERATOR, entity.AUTHORITY_SERVER_OPERATOR:
			authorityRiskProbability = riskProbability
		}
	}
	serverIspRiskProbability := e.countryConflictProbability(node.ServerNode.Country, ownerCountry)

	endPoint := len(node.ChildNodes) == 0

	if isCheckTld {
		if node.Zone.IsRoot() {
			// 只有根区管理机构与根服务器运营机构能删除根区的顶级域，产生消失风险。
			return weightRootNode * (weightRegistrationInRoot*registrationRiskProbability + weightAuthorityInRoot*authorityRiskProbability)
		}
		// 顶级域自身节点：注册局即域名归属方，只需考虑权威运营机构与网络运营商。
		return weightTldAuthority*authorityRiskProbability + weightTldIsp*serverIspRiskProbability
	}
	// 依赖的顶级域节点：注册局与权威运营机构可修改区文件；风险具有普遍性，权重下调。
	if node.Zone.IsTld() {
		return weightTldDependency * (weightRegistrationInRoot*registrationRiskProbability + weightAuthorityInRoot*authorityRiskProbability)
	}
	// 中间依赖节点：非直接依赖资源，风险权重下调。
	if !endPoint {
		return weightIntermediateNode * (weightRegistrationInRoot*registrationRiskProbability + weightAuthorityInRoot*authorityRiskProbability)
	}
	// 域名自身节点：注册、权威、网络运营商三维加权。
	return weightEndRegistration*registrationRiskProbability + weightEndAuthority*authorityRiskProbability + weightEndIsp*serverIspRiskProbability
}

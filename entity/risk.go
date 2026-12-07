package entity

// 风险等级枚举。
const (
	RISK_LEVEL_UNKNOWN   = 0
	RISK_LEVEL_NONE      = 1
	RISK_LEVEL_LOW       = 2
	RISK_LEVEL_MID       = 3
	RISK_LEVEL_HIGH      = 4
	RISK_LEVEL_VERY_HIGH = 5
)

// 风险存在状态枚举。
const (
	RISK_STATUS_UNKNOWN    = 0
	RISK_STATUS_NOT_EXISTS = 1
	RISK_STATUS_EXISTS     = 2
)

// 技术检查项状态枚举。
const (
	CHECK_STATUS_UNKNOWN = 0
	CHECK_STATUS_PASS    = 1
	CHECK_STATUS_UNPASS  = 2
)

// RiskLevelDesc 返回风险等级的中文描述。
func RiskLevelDesc(riskLevel int) string {
	switch riskLevel {
	case RISK_LEVEL_NONE:
		return "无风险"
	case RISK_LEVEL_LOW:
		return "低风险"
	case RISK_LEVEL_MID:
		return "一般风险"
	case RISK_LEVEL_HIGH:
		return "较大风险"
	case RISK_LEVEL_VERY_HIGH:
		return "重大风险"
	case RISK_LEVEL_UNKNOWN:
		return "风险未知"
	default:
		return "风险未知"
	}
}

// RiskResult 域名管理风险评估结果（核心评分的输出）。
type RiskResult struct {
	RiskScore float64 // 0-100，分数越高风险越大
	RiskLevel int     // RISK_LEVEL_* 枚举
	RiskDesc  string  // 等级描述
}

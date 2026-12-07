package provider

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// StaticCountryRelations 基于本地 JSON 配置的国家双边关系提供者。
// 开源版不内置任何双边关系数据，部署方应依据权威数据自行配置。
type StaticCountryRelations struct {
	relations map[string]uint16
}

type countryRelationsFile struct {
	Relations []struct {
		CountryA     string `json:"countryA"`
		CountryB     string `json:"countryB"`
		RelationType uint16 `json:"relationType"`
	} `json:"relations"`
}

// NewEmptyCountryRelations 创建空关系表：所有跨国家组合返回关系类型 0（未知）。
func NewEmptyCountryRelations() *StaticCountryRelations {
	return &StaticCountryRelations{relations: make(map[string]uint16)}
}

// NewStaticCountryRelationsFromFile 从 JSON 文件加载国家关系。
// 文件格式：{"relations":[{"countryA":"A国","countryB":"B国","relationType":5}]}
// 关系类型取值 0-10，安全系数映射见 diagnosis.CountryRelationSafetyValMap。
func NewStaticCountryRelationsFromFile(path string) (*StaticCountryRelations, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取国家关系文件失败: %w", err)
	}
	var file countryRelationsFile
	if err := json.Unmarshal(raw, &file); err != nil {
		return nil, fmt.Errorf("解析国家关系文件失败: %w", err)
	}
	relations := make(map[string]uint16, len(file.Relations)*2)
	for _, r := range file.Relations {
		if r.CountryA == "" || r.CountryB == "" {
			continue
		}
		relations[relationKey(r.CountryA, r.CountryB)] = r.RelationType
		relations[relationKey(r.CountryB, r.CountryA)] = r.RelationType
	}
	return &StaticCountryRelations{relations: relations}, nil
}

// RelationType 实现 CountryRelationProvider；未配置的组合返回 0。
func (s *StaticCountryRelations) RelationType(countryA, countryB string) uint16 {
	if s == nil {
		return 0
	}
	return s.relations[relationKey(countryA, countryB)]
}

func relationKey(a, b string) string {
	return strings.TrimSpace(a) + "|" + strings.TrimSpace(b)
}

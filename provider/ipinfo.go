package provider

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"sort"
)

// UnknownIPInfo 不做 IP 归属查询，所有 IP 归属均为未知。
// 按评估模型，国家未知的依赖资源按 0.5 的冲突概率处理。
type UnknownIPInfo struct{}

// Lookup 实现 IPInfoProvider。
func (UnknownIPInfo) Lookup(string) (IPInfo, bool) {
	return IPInfo{}, false
}

// CIDRIPInfo 基于本地 CIDR 数据文件提供 IP 归属查询（最长前缀匹配）。
// 数据可来自 MaxMind GeoLite2、APNIC 统计文件或自建 IP 归属库的导出。
type CIDRIPInfo struct {
	entries []cidrEntry
}

type cidrEntry struct {
	prefix netip.Prefix
	info   IPInfo
}

type ipInfoFile struct {
	Entries []struct {
		CIDR        string `json:"cidr"`
		Country     string `json:"country"`
		CountryCode string `json:"countryCode"`
		ISP         string `json:"isp"`
	} `json:"entries"`
}

// NewCIDRIPInfoFromFile 从 JSON 文件加载 IP 归属数据。
// 文件格式：{"entries":[{"cidr":"203.0.113.0/24","country":"美国","countryCode":"US","isp":"Example ISP"}]}
func NewCIDRIPInfoFromFile(path string) (*CIDRIPInfo, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取 IP 归属数据文件失败: %w", err)
	}
	var file ipInfoFile
	if err := json.Unmarshal(raw, &file); err != nil {
		return nil, fmt.Errorf("解析 IP 归属数据文件失败: %w", err)
	}
	entries := make([]cidrEntry, 0, len(file.Entries))
	for _, e := range file.Entries {
		prefix, err := netip.ParsePrefix(e.CIDR)
		if err != nil {
			return nil, fmt.Errorf("解析 CIDR %q 失败: %w", e.CIDR, err)
		}
		entries = append(entries, cidrEntry{
			prefix: prefix.Masked(),
			info: IPInfo{
				Country:     e.Country,
				CountryCode: e.CountryCode,
				ISP:         e.ISP,
			},
		})
	}
	// 最长前缀优先。
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].prefix.Bits() > entries[j].prefix.Bits()
	})
	return &CIDRIPInfo{entries: entries}, nil
}

// Lookup 实现 IPInfoProvider。
func (c *CIDRIPInfo) Lookup(ip string) (IPInfo, bool) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return IPInfo{}, false
	}
	addr = addr.Unmap()
	for _, entry := range c.entries {
		if entry.prefix.Contains(addr) {
			return entry.info, true
		}
	}
	return IPInfo{}, false
}

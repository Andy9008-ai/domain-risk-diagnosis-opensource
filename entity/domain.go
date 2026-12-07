package entity

import "strings"

// Domain 表示规范化后的域名（小写、无前导点、以 "." 结尾）。
type Domain struct {
	name string
}

// NewDomain 规范化域名：转小写、补齐结尾的 "."、去掉前导点。
func NewDomain(name string) Domain {
	name = strings.ToLower(name)
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	if name != "." {
		name = strings.TrimPrefix(name, ".")
	}
	return Domain{name: name}
}

// Name 返回规范化后的域名。
func (d Domain) Name() string {
	return d.name
}

// GetZones 返回域名从根到自身的区域层次以及相邻区域的父子依赖关系。
// 例如 "www.example.com." 返回 [".", "com.", "example.com.", "www.example.com."]。
func (d Domain) GetZones() ([]Zone, []ZoneRel) {
	var zones []Zone
	var zoneRels []ZoneRel
	subname := d.name
	lastIndex := strings.LastIndex(subname, ".")
	if d.name == "." {
		zones = append(zones, Zone{Name: "."})
		zoneRels = append(zoneRels, ZoneRel{Parent: &zones[0], Child: &zones[0]})
		return zones, zoneRels
	}
	for {
		if lastIndex+1 == len(d.name) {
			zones = append(zones, Zone{Name: "."})
			lastIndex = strings.LastIndex(d.name[:lastIndex], ".")
			continue
		}
		if lastIndex == -1 {
			zones = append(zones, Zone{Name: d.name})
			break
		}
		zoneName := d.name[lastIndex+1:]
		zones = append(zones, Zone{Name: zoneName})
		lastIndex = strings.LastIndex(d.name[:lastIndex], ".")
	}
	for i := 0; i < len(zones)-1; i++ {
		zones[i+1].Parent = &zones[i]
		zoneRels = append(zoneRels, ZoneRel{Parent: &zones[i], Child: &zones[i+1]})
	}
	return zones, zoneRels
}

// Zone 表示域名解析层次中的一个区域（以 "." 结尾）。
type Zone struct {
	ID     int
	Name   string
	Parent *Zone
}

// ZoneRel 表示区域之间的父子依赖关系。
type ZoneRel struct {
	Parent *Zone
	Child  *Zone
}

// GetStdZoneName 返回标准展示形式的区域名（顶级域带前导点）。
func (z Zone) GetStdZoneName() string {
	if z.IsTld() {
		return "." + strings.TrimSuffix(z.Name, ".")
	}
	return z.Name
}

// IsRoot 判断是否为根区。
func (z Zone) IsRoot() bool {
	return z.Name == "."
}

// IsTld 判断是否为顶级域区域，如 "com."。
func (z Zone) IsTld() bool {
	return len(strings.Split(z.Name, ".")) == 2
}

// IsTld 判断域名是否为顶级域（不含根）。
func IsTld(domainName string) bool {
	return domainName != "." && len(strings.Split(strings.Trim(domainName, "."), ".")) == 1
}

// cnSldMap 是 .cn/.hk 下需要按三级结构识别的公共二级后缀（公开数据）。
var cnSldMap = map[string]bool{
	"gov.cn.": true, "net.cn.": true, "com.cn.": true, "edu.cn.": true,
	"org.cn.": true, "ac.cn.": true, "mil.cn.": true,
	"ln.cn.": true, "gz.cn.": true, "ha.cn.": true, "sn.cn.": true, "yn.cn.": true,
	"zj.cn.": true, "fj.cn.": true, "ah.cn.": true, "sh.cn.": true, "gd.cn.": true,
	"jl.cn.": true, "sd.cn.": true, "jx.cn.": true, "hk.cn.": true, "qh.cn.": true,
	"hn.cn.": true, "he.cn.": true, "tj.cn.": true, "hl.cn.": true, "js.cn.": true,
	"hi.cn.": true, "sc.cn.": true, "xz.cn.": true, "xj.cn.": true, "sx.cn.": true,
	"gx.cn.": true, "nm.cn.": true, "hb.cn.": true, "bj.cn.": true, "cq.cn.": true,
	"mo.cn.": true, "tw.cn.": true, "nx.cn.": true, "gs.cn.": true,
	"edu.hk.": true, "gov.hk.": true, "org.hk.": true, "net.hk.": true, "com.hk.": true,
	"ac.hk.": true,
}

// GetRegistrationDomain 从任意域名中提取注册域名（含结尾 "."）。
// 仅对 .cn/.hk 的公共二级后缀做特殊处理，其余按倒数第二级标签截取，
// 生产环境可替换为完整的公共后缀列表（PSL）。
func GetRegistrationDomain(domainName string) string {
	if !strings.HasSuffix(domainName, ".") {
		domainName = domainName + "."
	}
	domain := NewDomain(domainName)
	domainZones, _ := domain.GetZones()
	if len(domainZones) <= 2 {
		return domainName
	}
	if strings.HasSuffix(domainName, ".cn.") || strings.HasSuffix(domainName, ".hk.") {
		thirdDomain := domainZones[2].Name
		if _, ok := cnSldMap[thirdDomain]; ok {
			end := 3
			if end >= len(domainZones) {
				end = len(domainZones) - 1
			}
			return domainZones[end].Name
		}
	}
	return domainZones[2].Name
}

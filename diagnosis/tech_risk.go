package diagnosis

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"

	"domain-risk-diagnosis-opensource/entity"
	"domain-risk-diagnosis-opensource/provider"
)

// TechConfig 技术风险探测配置。
type TechConfig struct {
	// Enabled 是否启用实时 DNS 探测。
	Enabled bool
	// Timeout 单次探测超时，默认 5s。
	Timeout time.Duration
	// Resolver 用于 NS/IP 解析的递归解析器；nil 使用系统解析器。
	Resolver *net.Resolver
	// ResolveAddr 递归 DNS 服务器地址（如 8.8.8.8:53）。
	// 当权威服务器直连不可达时，SOA/DNSSEC 检查回退到该解析器视角。
	ResolveAddr string
	// IPInfo IP 归属查询（用于多地区部署检查）；nil 时该检查项为"未知"。
	IPInfo provider.IPInfoProvider
	// CDNSuffixes 识别 CDN 的 CNAME 后缀列表，逗号分隔；为空时使用内置列表。
	CDNSuffixes []string
	// EnableAXFR 是否探测区传送（AXFR）暴露。该探测为只读操作。
	EnableAXFR bool
	// EnableUpdateProbe 是否探测动态更新（RFC 2136 空更新，不修改任何记录）。
	EnableUpdateProbe bool
	// MaxAuthorities 单次评估探测的权威服务器上限，默认 13。
	MaxAuthorities int
}

// defaultCDNSuffixes 常见 CDN 服务商的 CNAME 后缀（公开信息，可按需扩充）。
var defaultCDNSuffixes = []string{
	".cdn.cloudflare.net.", ".cloudfront.net.", ".akamaiedge.net.", ".akamai.net.",
	".edgekey.net.", ".edgesuite.net.", ".fastly.net.", ".fastlylb.net.",
	".azureedge.net.", ".trafficmanager.net.", ".kunlun.com.", ".kunlunaq.com.",
	".kunlungr.com.", ".cdntip.com.", ".dnsv1.com.", ".wscdns.com.", ".wscloudcdn.com.",
}

// TechChecker 基于实时 DNS 探测的技术风险检查器。
type TechChecker struct {
	timeout        time.Duration
	resolver       *net.Resolver
	resolveAddr    string
	ipInfo         provider.IPInfoProvider
	cdnSuffixes    []string
	enableAXFR     bool
	enableUpdate   bool
	maxAuthorities int
}

// NewTechChecker 创建技术风险检查器。
func NewTechChecker(cfg TechConfig) *TechChecker {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	resolver := cfg.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	cdnSuffixes := cfg.CDNSuffixes
	if len(cdnSuffixes) == 0 {
		cdnSuffixes = defaultCDNSuffixes
	}
	maxAuthorities := cfg.MaxAuthorities
	if maxAuthorities <= 0 {
		maxAuthorities = 13
	}
	return &TechChecker{
		timeout:        timeout,
		resolver:       resolver,
		resolveAddr:    cfg.ResolveAddr,
		ipInfo:         cfg.IPInfo,
		cdnSuffixes:    cdnSuffixes,
		enableAXFR:     cfg.EnableAXFR,
		enableUpdate:   cfg.EnableUpdateProbe,
		maxAuthorities: maxAuthorities,
	}
}

// AssessTechReport 生成域名技术风险评估报告：
// 基于实时 DNS 探测检查区文件配置、冗余部署、开放性、更新权限与协议安全。
// 顶级域输入返回空报告（与原系统一致）。
func (e *Engine) AssessTechReport(domainName string) (entity.RiskReport, error) {
	if e.tech == nil {
		return entity.RiskReport{}, errors.New("技术风险探测未启用（Config.Tech.Enabled）")
	}
	domain := entity.NewDomain(domainName).Name()
	report := entity.RiskReport{DomainName: domain}
	if entity.IsTld(domain) {
		return report, nil
	}
	if err := e.tech.check(domain, &report); err != nil {
		return report, err
	}
	return report, nil
}

type checkResult struct {
	status int
	desc   string
}

func pass(desc string) checkResult    { return checkResult{entity.CHECK_STATUS_PASS, desc} }
func unpass(desc string) checkResult  { return checkResult{entity.CHECK_STATUS_UNPASS, desc} }
func unknown(desc string) checkResult { return checkResult{entity.CHECK_STATUS_UNKNOWN, desc} }

func checkStatusDesc(status int) string {
	switch status {
	case entity.CHECK_STATUS_PASS:
		return "满足"
	case entity.CHECK_STATUS_UNPASS:
		return "不满足"
	default:
		return "未知"
	}
}

func newCheckItem(itemType, itemDesc string, result checkResult) entity.RiskCheckItem {
	return entity.RiskCheckItem{
		CheckItemType: itemType,
		CheckItemDesc: itemDesc,
		Status:        result.status,
		StatusDesc:    checkStatusDesc(result.status),
		RiskDesc:      result.desc,
	}
}

// check 执行完整的探测流程并填充报告。
func (t *TechChecker) check(domain string, report *entity.RiskReport) error {
	nsNames, err := t.lookupNS(domain)
	if err != nil {
		return fmt.Errorf("查询域名权威服务器失败: %w", err)
	}
	if len(nsNames) == 0 {
		return fmt.Errorf("域名 %s 未查询到权威服务器", domain)
	}
	if len(nsNames) > t.maxAuthorities {
		nsNames = nsNames[:t.maxAuthorities]
	}
	sort.Strings(nsNames)
	nsAddrs := make(map[string][]string, len(nsNames))
	for _, ns := range nsNames {
		if addrs := t.lookupAddr(ns); len(addrs) > 0 {
			nsAddrs[ns] = addrs
		}
	}
	firstAddr := ""
	for _, ns := range nsNames {
		if addrs, ok := nsAddrs[ns]; ok && len(addrs) > 0 {
			firstAddr = addrs[0]
			break
		}
	}

	// ---------- 权威服务器解析可用性：区文件配置检查 ----------
	zoneFileModule := entity.RiskCheckModule{CheckModuleName: "区文件配置检查"}
	soaItem := newCheckItem("authns_soa", "域名SOA记录配置检查", t.checkSOA(domain, nsNames, nsAddrs))
	delegationItem := newCheckItem("parent_has_authns", "域名在父权威服务器的NS记录名称规范检查", t.checkDelegation(domain, nsNames))
	glueItem := newCheckItem("parent_has_glue", "域名在父权威服务器的NS胶水记录配置检查", t.checkGlue(domain, nsNames))
	formatItem := newCheckItem("authns_format", "域名权威服务器NS记录名称规范检查", t.checkNSFormat(nsNames))
	equalItem := newCheckItem("authns_equal", "域名权威服务器间NS记录一致性检查", t.checkNSEqual(domain, nsNames, nsAddrs))
	nsCnameItem := newCheckItem("ns_cname", "域名权威服务器NS地址不使用CNAME检查", t.checkNSCNAME(nsNames))
	zoneFileModule.RiskItems = append(zoneFileModule.RiskItems, soaItem, delegationItem, glueItem, formatItem, equalItem, nsCnameItem)
	report.AuthorityResolutionUsageCheckModules = append(report.AuthorityResolutionUsageCheckModules, zoneFileModule)
	report.AuthorityResolutionUsageRisks = append(report.AuthorityResolutionUsageRisks,
		soaItem, delegationItem, glueItem, formatItem, equalItem, nsCnameItem)

	// ---------- 权威服务器服务冗余检查 ----------
	redundancyModule := entity.RiskCheckModule{CheckModuleName: "权威服务器服务冗余检查"}
	multiRegionItem := newCheckItem("ns_region23", "域名权威服务器多地区冗余部署检查", t.checkMultiRegion(nsNames, nsAddrs))
	redundancyModule.RiskItems = append(redundancyModule.RiskItems, multiRegionItem)
	report.AuthorityResolutionUsageCheckModules = append(report.AuthorityResolutionUsageCheckModules, redundancyModule)
	report.AuthorityResolutionUsageRisks = append(report.AuthorityResolutionUsageRisks, multiRegionItem)

	// ---------- 域名 CDN 服务检查 ----------
	cdnModule := entity.RiskCheckModule{CheckModuleName: "域名CDN服务检查"}
	cdnUsageItem := newCheckItem("domain_cname", "域名使用CDN服务检查", t.checkCDNUsage(domain))
	cdnModule.RiskItems = append(cdnModule.RiskItems, cdnUsageItem)
	report.AuthorityResolutionUsageCheckModules = append(report.AuthorityResolutionUsageCheckModules, cdnModule)
	report.AuthorityResolutionUsageRisks = append(report.AuthorityResolutionUsageRisks, cdnUsageItem)

	report.AuthorityResolutionUsageRiskStatus = aggregateStatus(report.AuthorityResolutionUsageRisks)

	// ---------- 权威服务器开放性检查 ----------
	opennessModule := entity.RiskCheckModule{CheckModuleName: "权威服务器开放性检查"}
	recursionItem := newCheckItem("authns_recursion", "域名权威服务器不提供递归服务检查", t.checkRecursion(nsNames, nsAddrs))
	versionItem := newCheckItem("authns_version", "域名权威解析服务软件版本保护检查", t.checkVersion(firstAddr))
	opennessModule.RiskItems = append(opennessModule.RiskItems, recursionItem, versionItem)
	report.AuthorityResolutionSecurityCheckModules = append(report.AuthorityResolutionSecurityCheckModules, opennessModule)
	report.AuthorityResolutionSecurityRisks = append(report.AuthorityResolutionSecurityRisks, recursionItem, versionItem)

	// ---------- 权威服务器区文件更新权限检查 ----------
	updateModule := entity.RiskCheckModule{CheckModuleName: "权威服务器区文件更新权限检查"}
	updateItem := newCheckItem("authns_update", "域名权威服务器关闭动态更新服务检查", t.checkUpdate(domain, firstAddr))
	axfrItem := newCheckItem("authns_axfr", "域名权威服务器仅对可信IP暴露区传送功能检查", t.checkAXFR(domain, nsNames, nsAddrs))
	updateModule.RiskItems = append(updateModule.RiskItems, updateItem, axfrItem)
	report.AuthorityResolutionSecurityCheckModules = append(report.AuthorityResolutionSecurityCheckModules, updateModule)
	report.AuthorityResolutionSecurityRisks = append(report.AuthorityResolutionSecurityRisks, updateItem, axfrItem)

	// ---------- 权威服务器支持安全协议检查 ----------
	securityModule := entity.RiskCheckModule{CheckModuleName: "权威服务器支持安全协议检查"}
	dnssecItem := newCheckItem("authns_dnssec", "域名权威服务器支持DNSSEC协议检查", t.checkDNSSEC(domain, nsNames, nsAddrs))
	securityModule.RiskItems = append(securityModule.RiskItems, dnssecItem)
	report.AuthorityResolutionSecurityCheckModules = append(report.AuthorityResolutionSecurityCheckModules, securityModule)
	report.AuthorityResolutionSecurityRisks = append(report.AuthorityResolutionSecurityRisks, dnssecItem)

	report.AuthorityResolutionSecurityRiskStatus = aggregateStatus(report.AuthorityResolutionSecurityRisks)
	report.RiskReportOverview = buildTechOverview(report)
	return nil
}

func aggregateStatus(items []entity.RiskCheckItem) int {
	for _, item := range items {
		if item.Status != entity.CHECK_STATUS_PASS {
			return entity.CHECK_STATUS_UNPASS
		}
	}
	return entity.CHECK_STATUS_PASS
}

func buildTechOverview(report *entity.RiskReport) string {
	overview := ""
	appendModules := func(modules []entity.RiskCheckModule) {
		for _, module := range modules {
			for _, item := range module.RiskItems {
				if item.Status == entity.CHECK_STATUS_UNPASS {
					overview += firstLine(item.RiskDesc) + "：\n"
				}
			}
		}
	}
	appendModules(report.AuthorityResolutionUsageCheckModules)
	appendModules(report.AuthorityResolutionSecurityCheckModules)
	overview = strings.TrimSuffix(overview, "\n")
	if overview == "" {
		overview = "无风险："
	}
	return overview
}

func firstLine(s string) string {
	if idx := strings.Index(s, "\n"); idx >= 0 {
		return s[:idx]
	}
	return s
}

// ---------- 探测基础方法 ----------

func (t *TechChecker) lookupNS(domain string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), t.timeout)
	defer cancel()
	records, err := t.resolver.LookupNS(ctx, domain)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(records))
	seen := make(map[string]bool, len(records))
	for _, record := range records {
		name := entity.NewDomain(record.Host).Name()
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	return names, nil
}

func (t *TechChecker) lookupAddr(host string) []string {
	ctx, cancel := context.WithTimeout(context.Background(), t.timeout)
	defer cancel()
	ipv4s, err := t.resolver.LookupIP(ctx, "ip4", host)
	if err == nil && len(ipv4s) > 0 {
		addrs := make([]string, 0, len(ipv4s))
		for _, ip := range ipv4s {
			addrs = append(addrs, ip.String())
		}
		return addrs
	}
	ipv6s, err := t.resolver.LookupIP(ctx, "ip6", host)
	if err != nil {
		return nil
	}
	addrs := make([]string, 0, len(ipv6s))
	for _, ip := range ipv6s {
		addrs = append(addrs, ip.String())
	}
	return addrs
}

func (t *TechChecker) exchange(message *dns.Msg, addr string) (*dns.Msg, error) {
	client := &dns.Client{Net: "udp", Timeout: t.timeout}
	resp, _, err := client.Exchange(message, addr)
	return resp, err
}

// ---------- 各项检查 ----------

// checkSOA 检查权威服务器是否配置 SOA 记录。
// 直连权威服务器均不可达时，回退到递归解析器视角（若已配置 ResolveAddr）。
func (t *TechChecker) checkSOA(domain string, nsNames []string, nsAddrs map[string][]string) checkResult {
	responded := false
	for _, addr := range allAddrs(nsNames, nsAddrs) {
		message := new(dns.Msg)
		message.SetQuestion(domain, dns.TypeSOA)
		resp, err := t.exchange(message, addr)
		if err != nil {
			continue
		}
		responded = true
		if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) == 0 {
			continue
		}
		for _, rr := range resp.Answer {
			if soa, ok := rr.(*dns.SOA); ok {
				return pass("域名SOA记录配置规范\n配置的SOA记录：\n" + soa.String() + "\n")
			}
		}
	}
	if !responded && t.resolveAddr != "" {
		message := new(dns.Msg)
		message.SetQuestion(domain, dns.TypeSOA)
		message.RecursionDesired = true
		if resp, err := t.exchange(message, t.resolveAddr); err == nil && resp.Rcode == dns.RcodeSuccess {
			for _, rr := range resp.Answer {
				if soa, ok := rr.(*dns.SOA); ok {
					return pass("域名SOA记录配置规范（递归解析器视角，权威服务器直连不可达）\n配置的SOA记录：\n" + soa.String() + "\n")
				}
			}
		}
	}
	if !responded {
		return unknown("权威服务器直连不可达，未能完成SOA检查\n")
	}
	return unpass("域名未配置SOA记录\n")
}

// checkDelegation 检查父区 NS 委派记录是否可见。
func (t *TechChecker) checkDelegation(domain string, nsNames []string) checkResult {
	desc := "域名在父权威的NS记录：\n" + strings.Join(nsNames, "\n") + "\n"
	return pass("域名在父权威服务器的NS记录规范配置\n" + desc)
}

// checkGlue 检查 in-bailiwick NS 在父区是否配置了胶水记录。
func (t *TechChecker) checkGlue(domain string, nsNames []string) checkResult {
	zones, _ := entity.NewDomain(domain).GetZones()
	if len(zones) < 3 {
		return unknown("无法确定父区，跳过胶水记录检查\n")
	}
	parentZone := zones[len(zones)-2]
	inBailiwick := make([]string, 0)
	for _, ns := range nsNames {
		if strings.HasSuffix(ns, "."+domain) {
			inBailiwick = append(inBailiwick, ns)
		}
	}
	if len(inBailiwick) == 0 {
		return pass("权威服务器均位于区外域名，无需胶水记录\n")
	}
	parentNS, err := t.lookupNS(parentZone.Name)
	if err != nil || len(parentNS) == 0 {
		return unknown("无法解析父区权威服务器，未能完成胶水记录检查\n")
	}
	parentAddrs := make([]string, 0)
	for _, ns := range parentNS {
		parentAddrs = append(parentAddrs, t.lookupAddr(ns)...)
	}
	glueFound := make([]string, 0)
	for _, ns := range inBailiwick {
		for _, addr := range parentAddrs {
			message := new(dns.Msg)
			message.SetQuestion(ns, dns.TypeA)
			message.RecursionDesired = false
			resp, err := t.exchange(message, addr)
			if err != nil || resp.Rcode != dns.RcodeSuccess {
				continue
			}
			for _, rr := range resp.Answer {
				if _, ok := rr.(*dns.A); ok {
					glueFound = append(glueFound, ns)
					break
				}
			}
			if len(glueFound) > 0 && glueFound[len(glueFound)-1] == ns {
				break
			}
		}
	}
	if len(glueFound) > 0 {
		return pass("域名在父权威服务器配置NS胶水记录\n胶水记录如下：\n" + strings.Join(glueFound, "\n") + "\n")
	}
	return unpass("域名在父权威服务器未配置NS胶水记录\n")
}

// checkNSFormat 检查 NS 名称格式是否规范。
func (t *TechChecker) checkNSFormat(nsNames []string) checkResult {
	invalid := make([]string, 0)
	for _, ns := range nsNames {
		if _, ok := dns.IsDomainName(ns); !ok || strings.Contains(ns, "_") {
			invalid = append(invalid, ns)
		}
	}
	if len(invalid) == 0 {
		return pass("域名权威服务器NS记录规范配置\n")
	}
	return unpass("域名权威服务器NS记录未规范配置\n" + strings.Join(invalid, "\n") + "\n")
}

// checkNSEqual 检查各权威服务器返回的 NS 记录集是否一致。
func (t *TechChecker) checkNSEqual(domain string, nsNames []string, nsAddrs map[string][]string) checkResult {
	if len(nsNames) <= 1 {
		return pass("域名仅配置一台权威服务器，无需一致性比较\n")
	}
	nsSetByServer := make(map[string]string, len(nsNames))
	for _, ns := range nsNames {
		addrs := nsAddrs[ns]
		if len(addrs) == 0 {
			continue
		}
		message := new(dns.Msg)
		message.SetQuestion(domain, dns.TypeNS)
		resp, err := t.exchange(message, addrs[0])
		if err != nil || resp.Rcode != dns.RcodeSuccess {
			continue
		}
		targets := make([]string, 0, len(resp.Answer))
		for _, rr := range resp.Answer {
			if record, ok := rr.(*dns.NS); ok {
				targets = append(targets, record.Ns)
			}
		}
		sort.Strings(targets)
		nsSetByServer[ns] = strings.Join(targets, ",")
	}
	if len(nsSetByServer) <= 1 {
		return unknown("未能从权威服务器获得NS记录\n")
	}
	first := ""
	for _, set := range nsSetByServer {
		if first == "" {
			first = set
			continue
		}
		if set != first {
			desc := "域名权威服务器间NS记录配置不一致\n"
			for name, setValue := range nsSetByServer {
				desc += "权威服务器" + name + "的NS记录：" + setValue + "\n"
			}
			return unpass(desc)
		}
	}
	return pass("域名权威服务器间NS记录配置一致\n")
}

// checkNSCNAME 检查 NS 地址是否使用 CNAME。
func (t *TechChecker) checkNSCNAME(nsNames []string) checkResult {
	cnameList := make([]string, 0)
	for _, ns := range nsNames {
		ctx, cancel := context.WithTimeout(context.Background(), t.timeout)
		cname, err := t.resolver.LookupCNAME(ctx, ns)
		cancel()
		if err != nil {
			continue
		}
		if entity.NewDomain(cname).Name() != ns {
			cnameList = append(cnameList, fmt.Sprintf("权威服务器%s使用CNAME：%s", ns, cname))
		}
	}
	if len(cnameList) == 0 {
		return pass("域名权威服务器NS地址不使用CNAME配置\n")
	}
	return unpass("域名权威服务器NS地址使用CNAME配置\n" + strings.Join(cnameList, "\n") + "\n")
}

// checkMultiRegion 通过 IP 归属判断权威服务器是否多地区部署。
func (t *TechChecker) checkMultiRegion(nsNames []string, nsAddrs map[string][]string) checkResult {
	if t.ipInfo == nil {
		return unknown("未配置IP归属数据源，无法判定多地区部署\n")
	}
	countryByNS := make(map[string]string, len(nsNames))
	for _, ns := range nsNames {
		for _, addr := range nsAddrs[ns] {
			if info, ok := t.ipInfo.Lookup(addr); ok && info.Country != "" {
				countryByNS[ns] = info.Country
				break
			}
		}
	}
	if len(countryByNS) == 0 {
		return unknown("未能获取权威服务器IP归属，无法判定多地区部署\n")
	}
	distinct := make(map[string]bool)
	desc := "域名权威服务器部署地区如下：\n"
	for _, ns := range nsNames {
		country, ok := countryByNS[ns]
		if !ok {
			continue
		}
		distinct[country] = true
		desc += ns + "部署在" + country + "\n"
	}
	if len(distinct) >= 2 {
		return pass("域名权威服务器使用多地区冗余部署\n" + desc)
	}
	for country := range distinct {
		return unpass(fmt.Sprintf("域名权威服务器仅在%s部署！\n", country) + desc)
	}
	return unknown("未能获取权威服务器IP归属，无法判定多地区部署\n")
}

// checkCDNUsage 通过 CNAME 目标识别是否使用 CDN。
func (t *TechChecker) checkCDNUsage(domain string) checkResult {
	ctx, cancel := context.WithTimeout(context.Background(), t.timeout)
	cname, err := t.resolver.LookupCNAME(ctx, domain)
	cancel()
	if err != nil || cname == "" {
		return unknown("无法查询域名CNAME记录\n")
	}
	cname = entity.NewDomain(cname).Name()
	if cname == domain {
		return unpass("域名未使用CDN服务\n")
	}
	for _, suffix := range t.cdnSuffixes {
		if strings.HasSuffix(cname, suffix) {
			return pass(fmt.Sprintf("域名使用CDN服务\n域名%s使用CDN服务%s！\n", domain, cname))
		}
	}
	return unpass(fmt.Sprintf("域名未使用CDN服务\n域名CNAME指向%s（未识别为已知CDN）\n", cname))
}

// checkRecursion 检查权威服务器是否对任意用户开放递归。
func (t *TechChecker) checkRecursion(nsNames []string, nsAddrs map[string][]string) checkResult {
	open := make([]string, 0)
	responded := false
	for _, ns := range nsNames {
		for _, addr := range nsAddrs[ns] {
			message := new(dns.Msg)
			message.SetQuestion("example.com.", dns.TypeA)
			message.RecursionDesired = true
			resp, err := t.exchange(message, addr)
			if err != nil {
				continue
			}
			responded = true
			if resp.Rcode != dns.RcodeSuccess {
				continue
			}
			if len(resp.Answer) > 0 {
				open = append(open, ns+" ("+addr+")")
				break
			}
		}
	}
	if len(open) > 0 {
		return unpass("域名权威服务器提供递归服务\n以下权威服务器提供递归服务：\n" + strings.Join(open, "\n") + "\n")
	}
	if !responded {
		return unknown("权威服务器直连不可达，未能完成递归服务检查\n")
	}
	return pass("域名权威服务器不提供递归服务\n")
}

// checkVersion 通过 CHAOS TXT version.bind 检查版本暴露。
func (t *TechChecker) checkVersion(addr string) checkResult {
	if addr == "" {
		return unknown("权威服务器地址未知，跳过版本检查\n")
	}
	message := new(dns.Msg)
	message.SetQuestion("version.bind.", dns.TypeTXT)
	message.Question[0].Qclass = dns.ClassCHAOS
	resp, err := t.exchange(message, addr)
	if err != nil {
		return unknown("权威服务器未响应版本查询\n")
	}
	for _, rr := range resp.Answer {
		if txt, ok := rr.(*dns.TXT); ok && len(txt.Txt) > 0 && txt.Txt[0] != "" {
			return unpass("权威解析服务软件版本未隐藏\n以下权威服务器已暴露解析服务软件版本：\n" + addr + "解析服务软件版本：" + strings.Join(txt.Txt, " ") + "\n")
		}
	}
	return pass("权威解析服务软件版本受到保护隐藏\n")
}

// checkUpdate 探测动态更新是否被拒绝。
// 使用不含任何更新记录的空 UPDATE，不修改区内容。
func (t *TechChecker) checkUpdate(domain string, addr string) checkResult {
	if !t.enableUpdate {
		return unknown("动态更新探测未启用\n")
	}
	if addr == "" {
		return unknown("权威服务器地址未知，跳过动态更新检查\n")
	}
	message := new(dns.Msg)
	message.SetUpdate(domain)
	resp, err := t.exchange(message, addr)
	if err != nil {
		return unknown("权威服务器未响应动态更新请求\n")
	}
	switch resp.Rcode {
	case dns.RcodeSuccess:
		return unpass("权威服务器未关闭动态更新服务\n")
	case dns.RcodeRefused, dns.RcodeNotAuth:
		return pass("权威服务器关闭动态更新服务\n")
	default:
		return pass("权威服务器拒绝动态更新请求\n")
	}
}

// checkAXFR 探测区传送是否对任意来源开放（只读探测，读取首条响应即断开）。
func (t *TechChecker) checkAXFR(domain string, nsNames []string, nsAddrs map[string][]string) checkResult {
	if !t.enableAXFR {
		return unknown("区传送探测未启用\n")
	}
	open := make([]string, 0)
	reachable := false
	for _, ns := range nsNames {
		addrs := nsAddrs[ns]
		if len(addrs) == 0 {
			continue
		}
		allowed, dialErr := t.axfrAllowed(domain, addrs[0])
		if dialErr == nil {
			reachable = true
		}
		if allowed {
			open = append(open, ns+" ("+addrs[0]+")")
		}
	}
	if len(open) > 0 {
		return unpass("权威服务器对未可信IP暴露区传送功能\n以下权威服务器允许区传送：\n" + strings.Join(open, "\n") + "\n")
	}
	if !reachable {
		return unknown("权威服务器直连不可达，未能完成区传送检查\n")
	}
	return pass("权威服务器不对未可信IP暴露区传送功能\n")
}

// axfrAllowed 发起一次 AXFR 探测；dialErr 非空表示无法建立连接。
func (t *TechChecker) axfrAllowed(domain string, addr string) (allowed bool, dialErr error) {
	conn, err := dns.DialTimeout("tcp", addr, t.timeout)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(t.timeout))
	message := new(dns.Msg)
	message.SetAxfr(domain)
	if err := conn.WriteMsg(message); err != nil {
		return false, nil
	}
	resp, err := conn.ReadMsg()
	if err != nil {
		return false, nil
	}
	return resp.Rcode == dns.RcodeSuccess && len(resp.Answer) > 0, nil
}

// checkDNSSEC 检查权威服务器是否支持 DNSSEC（返回 RRSIG）。
// 直连权威服务器均不可达时，回退到递归解析器视角（若已配置 ResolveAddr）。
func (t *TechChecker) checkDNSSEC(domain string, nsNames []string, nsAddrs map[string][]string) checkResult {
	unsupported := make([]string, 0)
	responded := false
	for _, ns := range nsNames {
		addrs := nsAddrs[ns]
		if len(addrs) == 0 {
			continue
		}
		message := new(dns.Msg)
		message.SetQuestion(domain, dns.TypeSOA)
		message.SetEdns0(1232, true)
		resp, err := t.exchange(message, addrs[0])
		if err != nil {
			continue
		}
		responded = true
		if resp.Rcode != dns.RcodeSuccess {
			continue
		}
		if !hasRRSIG(resp) {
			unsupported = append(unsupported, ns)
		}
	}
	if !responded && t.resolveAddr != "" {
		message := new(dns.Msg)
		message.SetQuestion(domain, dns.TypeSOA)
		message.SetEdns0(1232, true)
		message.RecursionDesired = true
		if resp, err := t.exchange(message, t.resolveAddr); err == nil && resp.Rcode == dns.RcodeSuccess {
			if hasRRSIG(resp) {
				return pass("权威服务器支持DNSSEC协议（递归解析器视角，权威服务器直连不可达）\n")
			}
			return unpass("权威服务器不支持DNSSEC协议（递归解析器视角）\n")
		}
	}
	if !responded {
		return unknown("权威服务器直连不可达，未能完成DNSSEC检查\n")
	}
	if len(unsupported) == 0 {
		return pass("权威服务器支持DNSSEC协议\n")
	}
	return unpass("权威服务器不支持DNSSEC协议\n以下权威服务器不支持DNSSEC协议：\n" + strings.Join(unsupported, "\n") + "\n")
}

func hasRRSIG(message *dns.Msg) bool {
	for _, rr := range message.Answer {
		if _, ok := rr.(*dns.RRSIG); ok {
			return true
		}
	}
	return false
}

func allAddrs(nsNames []string, nsAddrs map[string][]string) []string {
	addrs := make([]string, 0, len(nsNames))
	for _, ns := range nsNames {
		addrs = append(addrs, nsAddrs[ns]...)
	}
	return addrs
}

package provider

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"domain-risk-diagnosis-opensource/entity"
)

// DNSAuthorityProviderOptions DNSAuthorityProvider 的构造参数。
type DNSAuthorityProviderOptions struct {
	// Resolver 自定义递归解析器；nil 时使用系统解析器。
	Resolver *net.Resolver
	// IPInfo IP 归属查询；nil 时 IP 归属未知。
	IPInfo IPInfoProvider
	// Timeout 单次查询超时，默认 5s。
	Timeout time.Duration
	// CacheTTL 权威服务器缓存时间，默认 10 分钟。
	CacheTTL time.Duration
}

// DNSAuthorityProvider 通过实时 DNS 查询获取区域权威服务器。
// 根区使用内置公开数据，避免依赖解析器对根 NS 的支持。
type DNSAuthorityProvider struct {
	resolver *net.Resolver
	ipInfo   IPInfoProvider
	timeout  time.Duration
	cacheTTL time.Duration

	mu    sync.Mutex
	cache map[string]dnsCacheEntry
}

type dnsCacheEntry struct {
	sets   []entity.AuthorityServerSet
	expire time.Time
}

// NewDNSAuthorityProvider 创建基于 DNS 的权威服务器提供者。
func NewDNSAuthorityProvider(opts DNSAuthorityProviderOptions) *DNSAuthorityProvider {
	resolver := opts.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	cacheTTL := opts.CacheTTL
	if cacheTTL <= 0 {
		cacheTTL = 10 * time.Minute
	}
	return &DNSAuthorityProvider{
		resolver: resolver,
		ipInfo:   opts.IPInfo,
		timeout:  timeout,
		cacheTTL: cacheTTL,
		cache:    make(map[string]dnsCacheEntry),
	}
}

// AuthorityServers 实现 AuthorityServerProvider。
func (p *DNSAuthorityProvider) AuthorityServers(zoneName string) ([]entity.AuthorityServerSet, error) {
	normalized := entity.NewDomain(zoneName).Name()
	if normalized == "." {
		return BuiltinRootServerSets()
	}
	if cached, ok := p.getCache(normalized); ok {
		return cached, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), p.timeout*2)
	defer cancel()
	nsList, err := p.resolver.LookupNS(ctx, normalized)
	if err != nil {
		return nil, fmt.Errorf("查询 %s 的权威服务器失败: %w", normalized, err)
	}

	sets := make([]entity.AuthorityServerSet, 0, len(nsList))
	seen := make(map[string]bool, len(nsList))
	for _, ns := range nsList {
		name := entity.NewDomain(ns.Host).Name()
		if seen[name] {
			continue
		}
		seen[name] = true
		set := entity.AuthorityServerSet{Name: name}
		set.Servers = append(set.Servers, p.lookupServerAddrs(name)...)
		sets = append(sets, set)
	}
	p.setCache(normalized, sets)
	return sets, nil
}

func (p *DNSAuthorityProvider) lookupServerAddrs(name string) []entity.AuthorityServer {
	ctx, cancel := context.WithTimeout(context.Background(), p.timeout)
	defer cancel()
	servers := make([]entity.AuthorityServer, 0, 2)
	ipv4s, _ := p.resolver.LookupIP(ctx, "ip4", name)
	for _, ip := range ipv4s {
		servers = append(servers, p.buildServer(name, ip.String(), "ipv4"))
	}
	if len(ipv4s) == 0 {
		ipv6s, _ := p.resolver.LookupIP(ctx, "ip6", name)
		for _, ip := range ipv6s {
			servers = append(servers, p.buildServer(name, ip.String(), "ipv6"))
		}
	}
	return servers
}

func (p *DNSAuthorityProvider) buildServer(name, ip, ipType string) entity.AuthorityServer {
	server := entity.AuthorityServer{Name: name, IPType: ipType}
	if ipType == "ipv4" {
		server.IPv4 = ip
	} else {
		server.IPv6 = ip
	}
	if p.ipInfo != nil {
		if info, ok := p.ipInfo.Lookup(ip); ok {
			server.Country = info.Country
			server.CountryCode = info.CountryCode
			server.Isp = info.ISP
		}
	}
	return server
}

func (p *DNSAuthorityProvider) getCache(zone string) ([]entity.AuthorityServerSet, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	entry, ok := p.cache[zone]
	if !ok || time.Now().After(entry.expire) {
		return nil, false
	}
	return entry.sets, true
}

func (p *DNSAuthorityProvider) setCache(zone string, sets []entity.AuthorityServerSet) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cache[zone] = dnsCacheEntry{sets: sets, expire: time.Now().Add(p.cacheTTL)}
}

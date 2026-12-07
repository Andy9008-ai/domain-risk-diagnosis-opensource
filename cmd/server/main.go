package main

import (
	"context"
	"encoding/json"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"domain-risk-diagnosis-opensource/api"
	"domain-risk-diagnosis-opensource/diagnosis"
	"domain-risk-diagnosis-opensource/provider"
)

func main() {
	var (
		addr          = flag.String("addr", ":8080", "HTTP 服务监听地址")
		dnsServer     = flag.String("dns", "", "递归 DNS 服务器（如 8.8.8.8:53），为空使用系统解析器")
		timeout       = flag.Duration("timeout", 5*time.Second, "单次 DNS 查询超时")
		reference     = flag.String("reference", "中国", "评估基准国")
		tldRolesFile  = flag.String("tld-roles", "", "顶级域注册局数据文件（覆盖内置数据）")
		registrations = flag.String("registrations", "", "注册商/注册人 JSON 数据文件")
		relationsFile = flag.String("relations", "", "国家关系 JSON 数据文件")
		ipInfoFile    = flag.String("ipinfo", "", "IP 归属 CIDR 数据文件")
		enableRDAP    = flag.Bool("rdap", false, "启用 RDAP 查询注册商/注册人")
		enableTech    = flag.Bool("tech", true, "启用技术风险实时探测接口")
		enableAXFR    = flag.Bool("tech-axfr", true, "技术探测中启用 AXFR 只读探测")
		checkDomain   = flag.String("check", "", "指定域名时执行评分并输出 JSON 后退出（不启动服务）")
	)
	flag.Parse()

	resolver := net.DefaultResolver
	if *dnsServer != "" {
		dialer := &net.Dialer{Timeout: *timeout}
		dnsAddr := *dnsServer
		resolver = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				return dialer.DialContext(ctx, "udp", dnsAddr)
			},
		}
	}

	var ipInfo provider.IPInfoProvider = provider.UnknownIPInfo{}
	if *ipInfoFile != "" {
		cidrInfo, err := provider.NewCIDRIPInfoFromFile(*ipInfoFile)
		if err != nil {
			log.Fatalf("加载 IP 归属数据失败: %v", err)
		}
		ipInfo = cidrInfo
	}

	var registration provider.RegistrationProvider
	if *registrations != "" {
		staticRegistration, err := provider.NewStaticRegistrationProviderFromFile(*registrations)
		if err != nil {
			log.Fatalf("加载注册信息数据失败: %v", err)
		}
		registration = staticRegistration
	} else if *enableRDAP {
		registration = provider.NewRDAPRegistrationProvider()
	}

	roles, err := provider.NewDefaultRoleProvider(provider.DefaultRoleProviderOptions{
		TLDRolesFile:  *tldRolesFile,
		Registrations: registration,
	})
	if err != nil {
		log.Fatalf("初始化角色数据源失败: %v", err)
	}

	authorities := provider.NewDNSAuthorityProvider(provider.DNSAuthorityProviderOptions{
		Resolver: resolver,
		IPInfo:   ipInfo,
		Timeout:  *timeout,
	})

	relations := provider.NewEmptyCountryRelations()
	if *relationsFile != "" {
		relations, err = provider.NewStaticCountryRelationsFromFile(*relationsFile)
		if err != nil {
			log.Fatalf("加载国家关系数据失败: %v", err)
		}
	}

	engine, err := diagnosis.New(diagnosis.Config{
		Roles:            roles,
		Authorities:      authorities,
		CountryRelations: relations,
		ReferenceCountry: *reference,
		Tech: diagnosis.TechConfig{
			Enabled:           *enableTech,
			Timeout:           *timeout,
			Resolver:          resolver,
			ResolveAddr:       *dnsServer,
			IPInfo:            ipInfo,
			EnableAXFR:        *enableAXFR,
			EnableUpdateProbe: true,
		},
	})
	if err != nil {
		log.Fatalf("初始化评估引擎失败: %v", err)
	}

	if *checkDomain != "" {
		score, err := engine.AssessScore(*checkDomain)
		if err != nil {
			log.Fatalf("风险评估失败: %v", err)
		}
		output, _ := json.MarshalIndent(score, "", "  ")
		os.Stdout.Write(output)
		os.Stdout.Write([]byte("\n"))
		return
	}

	server := &http.Server{
		Addr:              *addr,
		Handler:           api.NewRouter(engine),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		log.Printf("domain-risk-diagnosis-opensource 服务启动于 %s", *addr)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("服务启动失败: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = server.Shutdown(ctx)
	log.Println("服务已退出")
}

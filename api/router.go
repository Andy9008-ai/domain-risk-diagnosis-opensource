package api

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"

	"domain-risk-diagnosis-opensource/diagnosis"
)

// ResponseVO 统一响应结构。
type ResponseVO struct {
	Code    int         `json:"code"`
	Message string      `json:"message"`
	Data    interface{} `json:"data"`
}

func ok(data interface{}) ResponseVO {
	return ResponseVO{Code: http.StatusOK, Message: "", Data: data}
}

func fail(code int, message string) ResponseVO {
	return ResponseVO{Code: code, Message: message, Data: nil}
}

// NewRouter 创建 HTTP 路由。
//
//	GET /api/v1/risk/score?domain=example.com     管理风险评分
//	GET /api/v1/risk/report?domain=example.com    管理风险报告（checkRoot 默认 true）
//	GET /api/v1/risk/tech?domain=example.com      技术风险报告（实时 DNS 探测）
//	GET /healthz                                  健康检查
func NewRouter(engine *diagnosis.Engine) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/risk/score", func(w http.ResponseWriter, r *http.Request) {
		domain, ok := queryDomain(w, r)
		if !ok {
			return
		}
		result, err := engine.AssessScore(domain)
		writeResult(w, result, err)
	})
	mux.HandleFunc("GET /api/v1/risk/report", func(w http.ResponseWriter, r *http.Request) {
		domain, ok := queryDomain(w, r)
		if !ok {
			return
		}
		checkRoot := r.URL.Query().Get("checkRoot") != "false"
		report, err := engine.AssessReport(domain, checkRoot)
		writeResult(w, report, err)
	})
	mux.HandleFunc("GET /api/v1/risk/tech", func(w http.ResponseWriter, r *http.Request) {
		domain, ok := queryDomain(w, r)
		if !ok {
			return
		}
		report, err := engine.AssessTechReport(domain)
		writeResult(w, report, err)
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, ok("ok"))
	})
	return withRecover(mux)
}

func queryDomain(w http.ResponseWriter, r *http.Request) (string, bool) {
	domain := strings.TrimSpace(r.URL.Query().Get("domain"))
	if domain == "" {
		writeJSON(w, fail(http.StatusBadRequest, "域名不能为空"))
		return "", false
	}
	if !validDomain(domain) {
		writeJSON(w, fail(http.StatusBadRequest, "域名格式不合法"))
		return "", false
	}
	return domain, true
}

func validDomain(domain string) bool {
	if len(domain) > 253 || strings.ContainsAny(domain, " /\\") {
		return false
	}
	for _, r := range domain {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '-', r == '.', r == '_', r > 127:
		default:
			return false
		}
	}
	return true
}

func writeResult(w http.ResponseWriter, data interface{}, err error) {
	if err != nil {
		writeJSON(w, fail(http.StatusBadRequest, err.Error()))
		return
	}
	writeJSON(w, ok(data))
}

func writeJSON(w http.ResponseWriter, body ResponseVO) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(body); err != nil {
		log.Printf("write response failed: %v", err)
	}
}

func withRecover(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if err := recover(); err != nil {
				log.Printf("panic in %s %s: %v", r.Method, r.URL.Path, err)
				writeJSON(w, fail(http.StatusInternalServerError, "内部错误"))
			}
		}()
		next.ServeHTTP(w, r)
	})
}

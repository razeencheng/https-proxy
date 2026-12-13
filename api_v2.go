package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// registerV2API registers all v2 REST API routes on the given mux.
// The StatsDB must be non-nil; if it is nil the routes will return 503.
func registerV2API(mux *http.ServeMux, statsDB *StatsDB, retentionDaysOpts ...int) {
	retentionDays := 90
	if len(retentionDaysOpts) > 0 && retentionDaysOpts[0] > 0 {
		retentionDays = retentionDaysOpts[0]
	}

	// Wrapper that checks StatsDB availability
	check := func(handler func(w http.ResponseWriter, r *http.Request)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if statsDB == nil {
				writeJSONResponse(w, WebResponse{Success: false, Error: "Stats database not available"}, http.StatusServiceUnavailable)
				return
			}
			handler(w, r)
		}
	}

	// Metadata endpoint: informs dashboard of server local date & retention window
	mux.HandleFunc("/api/v2/meta", check(func(w http.ResponseWriter, r *http.Request) {
		now := time.Now()
		today := now.Format("2006-01-02")
		minDate := now.AddDate(0, 0, -(retentionDays - 1)).Format("2006-01-02")
		writeJSONResponse(w, WebResponse{
			Success: true,
			Data: map[string]interface{}{
				"retention_days": retentionDays,
				"today":          today,
				"min_date":       minDate,
				"server_time":    now.Format(time.RFC3339),
			},
		}, http.StatusOK)
	}))

	mux.HandleFunc("/api/v2/overview", check(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		start := q.Get("start")
		end := q.Get("end")
		user := q.Get("user")
		compare := q.Get("compare") == "1" || q.Get("compare") == "true"

		var (
			overview *OverviewStats
			err      error
		)
		if start != "" && end != "" {
			overview, err = statsDB.GetOverviewRange(start, end, user)
			if err == nil && compare {
				if prevStart, prevEnd, ok := computePreviousRange(start, end, retentionDays); ok {
					if prev, prevErr := statsDB.GetOverviewRange(prevStart, prevEnd, user); prevErr == nil {
						overview.Previous = prev
					}
				}
			}
		} else {
			overview, err = statsDB.GetOverview()
		}

		if err != nil {
			writeJSONResponse(w, WebResponse{Success: false, Error: err.Error()}, http.StatusInternalServerError)
			return
		}
		writeJSONResponse(w, WebResponse{Success: true, Data: overview}, http.StatusOK)
	}))

	mux.HandleFunc("/api/v2/users", check(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		start := q.Get("start")
		end := q.Get("end")

		var (
			users []DBUserStats
			err   error
		)
		if start != "" && end != "" {
			users, err = statsDB.GetUsersRange(start, end)
		} else {
			users, err = statsDB.GetAllUsers()
		}
		if err != nil {
			writeJSONResponse(w, WebResponse{Success: false, Error: err.Error()}, http.StatusInternalServerError)
			return
		}
		writeJSONResponse(w, WebResponse{Success: true, Data: users}, http.StatusOK)
	}))

	mux.HandleFunc("/api/v2/users/", check(func(w http.ResponseWriter, r *http.Request) {
		username := r.URL.Path[len("/api/v2/users/"):]
		if username == "" {
			writeJSONResponse(w, WebResponse{Success: false, Error: "username required"}, http.StatusBadRequest)
			return
		}
		user, err := statsDB.GetUser(username)
		if err != nil {
			writeJSONResponse(w, WebResponse{Success: false, Error: "user not found"}, http.StatusNotFound)
			return
		}
		writeJSONResponse(w, WebResponse{Success: true, Data: user}, http.StatusOK)
	}))

	mux.HandleFunc("/api/v2/domains", check(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		limit := 50
		if l := q.Get("limit"); l != "" {
			if n, err := strconv.Atoi(l); err == nil && n > 0 {
				limit = n
			}
		}
		user := q.Get("user")
		start := q.Get("start")
		end := q.Get("end")
		search := q.Get("q")

		var (
			domains []DBDomainStats
			err     error
		)
		if start != "" && end != "" {
			domains, err = statsDB.GetTopDomainsRange(start, end, limit, user, search)
		} else {
			domains, err = statsDB.GetTopDomains(limit, user)
		}
		if err != nil {
			writeJSONResponse(w, WebResponse{Success: false, Error: err.Error()}, http.StatusInternalServerError)
			return
		}
		writeJSONResponse(w, WebResponse{Success: true, Data: domains}, http.StatusOK)
	}))

	mux.HandleFunc("/api/v2/trends", check(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		start := q.Get("start")
		end := q.Get("end")
		granularity := q.Get("granularity")
		user := q.Get("user")

		var (
			trends []DBTrendPoint
			err    error
		)
		if granularity != "" || (start != "" && end != "") {
			if granularity == "" {
				granularity = "day"
			}
			trends, err = statsDB.GetTrendsRange(start, end, granularity, user)
		} else {
			rangeStr := q.Get("range")
			if rangeStr == "" {
				rangeStr = "1h"
			}
			trends, err = statsDB.GetTrends(rangeStr)
		}
		if err != nil {
			writeJSONResponse(w, WebResponse{Success: false, Error: err.Error()}, http.StatusInternalServerError)
			return
		}
		writeJSONResponse(w, WebResponse{Success: true, Data: trends}, http.StatusOK)
	}))

	mux.HandleFunc("/api/v2/countries", check(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		start := q.Get("start")
		end := q.Get("end")
		user := q.Get("user")

		var (
			countries []DBCountryStats
			err       error
		)
		if start != "" && end != "" {
			countries, err = statsDB.GetCountryStatsRange(start, end, user)
		} else {
			countries, err = statsDB.GetCountryStats()
		}
		if err != nil {
			writeJSONResponse(w, WebResponse{Success: false, Error: err.Error()}, http.StatusInternalServerError)
			return
		}
		writeJSONResponse(w, WebResponse{Success: true, Data: countries}, http.StatusOK)
	}))
}

// computePreviousRange returns the immediately preceding equal-span rolling date
// window [prevStart, prevEnd] if it falls entirely within the retention window.
func computePreviousRange(startStr, endStr string, retentionDays int) (string, string, bool) {
	startT, err1 := time.ParseInLocation("2006-01-02", startStr, time.Local)
	endT, err2 := time.ParseInLocation("2006-01-02", endStr, time.Local)
	if err1 != nil || err2 != nil || endT.Before(startT) {
		return "", "", false
	}

	spanDays := int(endT.Sub(startT).Hours()/24) + 1
	if spanDays >= retentionDays {
		return "", "", false
	}

	minDate := time.Now().AddDate(0, 0, -(retentionDays - 1)).Format("2006-01-02")
	prevEnd := startT.AddDate(0, 0, -1)
	prevStart := prevEnd.AddDate(0, 0, -(spanDays - 1))
	if prevStart.Format("2006-01-02") < minDate {
		return "", "", false
	}

	return prevStart.Format("2006-01-02"), prevEnd.Format("2006-01-02"), true
}

// writeJSONResponseV2 is a helper that sets JSON content type and writes body.
func writeJSONResponseV2(w http.ResponseWriter, data interface{}, statusCode int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	json.NewEncoder(w).Encode(data)
}

// registerV2RoutingAPI registers v2 routing management & probing endpoints.
func registerV2RoutingAPI(mux *http.ServeMux, rm *RouteManager) {
	checkRouter := func(handler func(w http.ResponseWriter, r *http.Request)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if rm == nil {
				writeJSONResponse(w, WebResponse{Success: false, Error: "Routing manager not available"}, http.StatusServiceUnavailable)
				return
			}
			// Enforce CSRF defense-in-depth on all mutating routing endpoints:
			// 1) Sec-Fetch-Site / Origin same-origin check
			// 2) Custom header X-Requested-With (blocks cross-site simple form requests even with mTLS)
			// 3) Strict application/json Content-Type when sending a body
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				if err := verifyAdminCSRFOrigin(r); err != nil {
					writeJSONResponse(w, WebResponse{Success: false, Error: err.Error()}, http.StatusForbidden)
					return
				}
				if strings.TrimSpace(r.Header.Get("X-Requested-With")) == "" {
					writeJSONResponse(w, WebResponse{Success: false, Error: "missing required X-Requested-With header"}, http.StatusForbidden)
					return
				}
				if r.Method == http.MethodPost || r.Method == http.MethodPut {
					ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
					if !strings.HasPrefix(ct, "application/json") {
						writeJSONResponse(w, WebResponse{Success: false, Error: "Content-Type must be application/json"}, http.StatusUnsupportedMediaType)
						return
					}
				}
			}
			handler(w, r)
		}
	}

	// GET /api/v2/routing/outbounds -> sanitized outbounds + traffic counters + revision
	mux.HandleFunc("/api/v2/routing/outbounds", checkRouter(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSONResponse(w, WebResponse{Success: false, Error: "Method not allowed"}, http.StatusMethodNotAllowed)
			return
		}
		writeJSONResponse(w, WebResponse{
			Success: true,
			Data: map[string]interface{}{
				"revision":         rm.Revision(),
				"default_outbound": rm.defaultOutbound,
				"max_hops":         rm.MaxHops(),
				"outbounds":        rm.ListOutbounds(),
			},
		}, http.StatusOK)
	}))

	// POST /api/v2/routing/outbounds/test -> live TCP + UDP connectivity probe
	mux.HandleFunc("/api/v2/routing/outbounds/test", checkRouter(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSONResponse(w, WebResponse{Success: false, Error: "Method not allowed"}, http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Tag string `json:"tag"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeJSONResponse(w, WebResponse{Success: false, Error: "invalid JSON body"}, http.StatusBadRequest)
			return
		}
		req.Tag = strings.TrimSpace(req.Tag)
		if req.Tag == "" {
			writeJSONResponse(w, WebResponse{Success: false, Error: "tag is required"}, http.StatusBadRequest)
			return
		}
		res, err := rm.ProbeOutbound(r.Context(), req.Tag)
		if err != nil {
			writeJSONResponse(w, WebResponse{Success: false, Error: err.Error()}, http.StatusBadRequest)
			return
		}
		writeJSONResponse(w, WebResponse{Success: true, Data: res}, http.StatusOK)
	}))

	// GET / POST /api/v2/routing/rules
	mux.HandleFunc("/api/v2/routing/rules", checkRouter(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			rules, err := rm.ListRules()
			if err != nil {
				writeJSONResponse(w, WebResponse{Success: false, Error: err.Error()}, http.StatusInternalServerError)
				return
			}
			writeJSONResponse(w, WebResponse{
				Success: true,
				Data: map[string]interface{}{
					"revision": rm.Revision(),
					"rules":    rules,
				},
			}, http.StatusOK)

		case http.MethodPost:
			var req struct {
				// Single rule fields
				Type     string `json:"type"`
				Value    string `json:"value"`
				Outbound string `json:"outbound"`
				Enabled  *bool  `json:"enabled"`
				Note     string `json:"note"`
				// Batch import field
				Raw string `json:"raw"`
			}
			dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&req); err != nil {
				writeJSONResponse(w, WebResponse{Success: false, Error: "invalid JSON body"}, http.StatusBadRequest)
				return
			}

			if strings.TrimSpace(req.Raw) != "" {
				inserted, skipped, parseErrs, rev, err := rm.BatchImportRules(req.Raw, req.Outbound, req.Note)
				if err != nil {
					writeJSONResponse(w, WebResponse{Success: false, Error: err.Error()}, http.StatusBadRequest)
					return
				}
				writeJSONResponse(w, WebResponse{
					Success: true,
					Data: map[string]interface{}{
						"inserted":     inserted,
						"skipped":      skipped,
						"parse_errors": parseErrs,
						"revision":     rev,
					},
				}, http.StatusOK)
				return
			}

			enabled := true
			if req.Enabled != nil {
				enabled = *req.Enabled
			}
			created, rev, err := rm.CreateRule(req.Type, req.Value, req.Outbound, req.Note, enabled)
			if err != nil {
				status := http.StatusBadRequest
				if strings.Contains(strings.ToLower(err.Error()), "unique") || strings.Contains(strings.ToLower(err.Error()), "already exists") {
					status = http.StatusConflict
				}
				writeJSONResponse(w, WebResponse{Success: false, Error: err.Error()}, status)
				return
			}
			writeJSONResponse(w, WebResponse{
				Success: true,
				Data: map[string]interface{}{
					"rule":     created,
					"revision": rev,
				},
			}, http.StatusCreated)

		default:
			writeJSONResponse(w, WebResponse{Success: false, Error: "Method not allowed"}, http.StatusMethodNotAllowed)
		}
	}))

	// PUT / DELETE /api/v2/routing/rules/{id}
	mux.HandleFunc("/api/v2/routing/rules/", checkRouter(func(w http.ResponseWriter, r *http.Request) {
		idStr := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/api/v2/routing/rules/"))
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil || id <= 0 {
			writeJSONResponse(w, WebResponse{Success: false, Error: "invalid rule id"}, http.StatusBadRequest)
			return
		}

		switch r.Method {
		case http.MethodPut:
			var req struct {
				Type              string `json:"type"`
				Value             string `json:"value"`
				Outbound          string `json:"outbound"`
				Enabled           *bool  `json:"enabled"`
				Note              string `json:"note"`
				ExpectedUpdatedAt string `json:"expected_updated_at"`
			}
			dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&req); err != nil {
				writeJSONResponse(w, WebResponse{Success: false, Error: "invalid JSON body"}, http.StatusBadRequest)
				return
			}
			enabled := true
			if req.Enabled != nil {
				enabled = *req.Enabled
			}
			updated, rev, err := rm.UpdateRule(id, req.Type, req.Value, req.Outbound, req.Note, enabled, req.ExpectedUpdatedAt)
			if err != nil {
				status := http.StatusBadRequest
				if errors.Is(err, sql.ErrNoRows) || strings.Contains(err.Error(), "not found") {
					status = http.StatusNotFound
				} else if errors.Is(err, ErrRoutingRuleConflict) || strings.Contains(strings.ToLower(err.Error()), "unique") || strings.Contains(strings.ToLower(err.Error()), "already exists") {
					status = http.StatusConflict
				}
				writeJSONResponse(w, WebResponse{Success: false, Error: err.Error()}, status)
				return
			}
			writeJSONResponse(w, WebResponse{
				Success: true,
				Data: map[string]interface{}{
					"rule":     updated,
					"revision": rev,
				},
			}, http.StatusOK)

		case http.MethodDelete:
			deleted, rev, err := rm.DeleteRule(id)
			if err != nil {
				writeJSONResponse(w, WebResponse{Success: false, Error: err.Error()}, http.StatusInternalServerError)
				return
			}
			if !deleted {
				writeJSONResponse(w, WebResponse{Success: false, Error: "rule not found"}, http.StatusNotFound)
				return
			}
			writeJSONResponse(w, WebResponse{
				Success: true,
				Data: map[string]interface{}{
					"deleted":  true,
					"id":       id,
					"revision": rev,
				},
			}, http.StatusOK)

		default:
			writeJSONResponse(w, WebResponse{Success: false, Error: "Method not allowed"}, http.StatusMethodNotAllowed)
		}
	}))

	// GET /api/v2/routing/match?target=api.openai.com&proto=tcp
	mux.HandleFunc("/api/v2/routing/match", checkRouter(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSONResponse(w, WebResponse{Success: false, Error: "Method not allowed"}, http.StatusMethodNotAllowed)
			return
		}
		rawTarget := strings.TrimSpace(r.URL.Query().Get("target"))
		if rawTarget == "" {
			writeJSONResponse(w, WebResponse{Success: false, Error: "target query parameter is required"}, http.StatusBadRequest)
			return
		}
		proto := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("proto")))
		if proto == "" {
			proto = "tcp"
		}

		// Normalize URL, host:port, [ipv6]:port, or raw IPv4/IPv6/domain cleanly
		cleanTarget := extractMatchHost(rawTarget)

		matchCtx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		dec, resolvedIP := rm.MatchWithResolver(matchCtx, cleanTarget, rm.DirectDialer())
		cancel()

		outType := "direct"
		udpPolicy := UDPPolicyProxy
		remoteDNS := false
		outboundAvailable := false
		if d, ok := rm.GetOutbound(dec.Outbound); ok && d != nil {
			outboundAvailable = true
			if meta, ok := d.(OutboundMeta); ok {
				outType = meta.Type()
				udpPolicy = meta.UDPPolicy()
				remoteDNS = meta.RemoteDNS()
			}
		} else if dec.Outbound != DirectOutboundTag {
			outType = "missing"
			udpPolicy = UDPPolicyReject
		}

		resolvedIPStr := ""
		if resolvedIP != nil {
			resolvedIPStr = resolvedIP.String()
		}

		writeJSONResponse(w, WebResponse{
			Success: true,
			Data: map[string]interface{}{
				"target":             dec.Target,
				"outbound":           dec.Outbound,
				"outbound_type":      outType,
				"outbound_available": outboundAvailable,
				"matched":            dec.Matched,
				"rule":               dec.Rule,
				"resolved_ip":        resolvedIPStr,
				"proto":              proto,
				"udp_policy":         udpPolicy,
				"remote_dns":         remoteDNS,
				"revision":           dec.Revision,
			},
		}, http.StatusOK)
	}))
}

func extractMatchHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	// Strip path if pasted without scheme (e.g. "example.com/foo")
	if slash := strings.IndexByte(s, '/'); slash >= 0 {
		s = s[:slash]
	}
	// Raw IPv4/IPv6 literal without port (e.g. "2001:db8::1")
	if addr, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")); err == nil {
		return addr.String()
	}
	// host:port or [ipv6]:port
	if h, _, err := net.SplitHostPort(s); err == nil && h != "" {
		return h
	}
	return strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
}

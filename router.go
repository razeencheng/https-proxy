package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	DirectOutboundTag = "direct"

	RuleTypeDomain        = "domain"
	RuleTypeDomainSuffix  = "domain_suffix"
	RuleTypeDomainKeyword = "domain_keyword"
	RuleTypeCIDR          = "cidr"

	UDPPolicyProxy  = "proxy"
	UDPPolicyReject = "reject"

	proxyHopsHeader      = "X-Https-Proxy-Hops"
	maxRuleValueLen      = 255
	maxRuleNoteLen       = 256
	maxBatchImportLines  = 2000
)

func isValidOutboundTag(tag string) bool {
	if tag == "" || len(tag) > 64 {
		return false
	}
	for _, r := range tag {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}

// isBlockedHost guards against SSRF to private, loopback, link-local, non-canonical numeric IPv4
// (e.g. 127.1, 0177.0.0.1, 0x7f000001, 2130706433), localhost, and local/single-label hostnames.
func isBlockedHost(host string, allowPrivate bool) bool {
	h := strings.TrimSpace(host)
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return isBlockedUDPTarget(ip, allowPrivate)
	}
	if allowPrivate {
		return false
	}

	lower := strings.ToLower(h)
	// Block localhost, mDNS/internal suffixes, and single-label intranet hostnames (e.g. "router", "metadata").
	if lower == "localhost" ||
		strings.HasSuffix(lower, ".localhost") ||
		strings.HasSuffix(lower, ".local") ||
		strings.HasSuffix(lower, ".internal") ||
		strings.HasSuffix(lower, ".home.arpa") ||
		!strings.Contains(lower, ".") {
		return true
	}

	// Block non-canonical numeric IPv4 representations (e.g. 127.1, 0177.0.0.1, 0x7f.0.0.1)
	// that inet_aton / getaddrinfo on upstream proxies might interpret as loopback/private IPs.
	parts := strings.Split(lower, ".")
	if len(parts) <= 4 {
		allNumeric := true
		for _, part := range parts {
			if !isNumericIPv4Part(part) {
				allNumeric = false
				break
			}
		}
		if allNumeric {
			return true
		}
	}
	return false
}

func isNumericIPv4Part(s string) bool {
	if s == "" {
		return false
	}
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		if len(s) == 2 {
			return false
		}
		for i := 2; i < len(s); i++ {
			c := s[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
		return true
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// NormalizeRoutingRule validates and canonicalizes a routing rule type and value.
func NormalizeRoutingRule(ruleType, value string) (string, string, error) {
	t := strings.ToLower(strings.TrimSpace(ruleType))
	v := strings.TrimSpace(value)
	if v == "" {
		return "", "", errors.New("rule value is required")
	}
	if len(v) > maxRuleValueLen {
		return "", "", fmt.Errorf("rule value exceeds max length %d", maxRuleValueLen)
	}

	switch t {
	case RuleTypeDomain:
		v = strings.ToLower(strings.TrimSuffix(v, "."))
		if strings.HasPrefix(v, "*.") || strings.HasPrefix(v, ".") {
			return "", "", fmt.Errorf("exact domain %q must not start with wildcard or dot; use domain_suffix instead", value)
		}
		if strings.ContainsAny(v, " \t\r\n/:") {
			return "", "", fmt.Errorf("invalid domain %q", value)
		}
		if net.ParseIP(v) != nil {
			return "", "", fmt.Errorf("value %q is an IP address; use cidr type instead", value)
		}
		return RuleTypeDomain, v, nil

	case RuleTypeDomainSuffix:
		v = strings.ToLower(v)
		v = strings.TrimPrefix(v, "*.")
		v = strings.TrimPrefix(v, ".")
		v = strings.TrimSuffix(v, ".")
		if v == "" || strings.ContainsAny(v, " \t\r\n/:*") {
			return "", "", fmt.Errorf("invalid domain_suffix %q", value)
		}
		if net.ParseIP(v) != nil {
			return "", "", fmt.Errorf("value %q is an IP address; use cidr type instead", value)
		}
		return RuleTypeDomainSuffix, v, nil

	case RuleTypeDomainKeyword:
		v = strings.ToLower(v)
		if strings.ContainsAny(v, " \t\r\n") {
			return "", "", fmt.Errorf("invalid domain_keyword %q", value)
		}
		return RuleTypeDomainKeyword, v, nil

	case RuleTypeCIDR:
		if strings.Contains(v, "/") {
			pfx, err := netip.ParsePrefix(v)
			if err != nil {
				return "", "", fmt.Errorf("invalid CIDR %q: %w", value, err)
			}
			// Canonicalize IPv4-mapped IPv6 CIDRs (e.g. ::ffff:10.0.0.0/104 -> 10.0.0.0/8)
			if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
				pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96)
			}
			return RuleTypeCIDR, pfx.Masked().String(), nil
		}
		addr, err := netip.ParseAddr(v)
		if err != nil {
			return "", "", fmt.Errorf("invalid IP/CIDR %q: %w", value, err)
		}
		addr = addr.Unmap()
		bits := 32
		if addr.Is6() {
			bits = 128
		}
		return RuleTypeCIDR, netip.PrefixFrom(addr, bits).String(), nil

	default:
		return "", "", fmt.Errorf("unsupported rule type %q (expected domain, domain_suffix, domain_keyword, or cidr)", ruleType)
	}
}

// ParseBatchRoutingInput parses newline-separated domains, suffixes, IPs, or CIDRs
// with optional # comments into normalized RoutingRules.
func ParseBatchRoutingInput(raw, outbound, note string) ([]RoutingRule, []string) {
	lines := strings.Split(raw, "\n")
	if len(lines) > maxBatchImportLines {
		return nil, []string{fmt.Sprintf("batch import exceeds max %d lines", maxBatchImportLines)}
	}
	if len(note) > maxRuleNoteLen {
		note = string([]rune(note)[:maxRuleNoteLen])
	}
	rules := make([]RoutingRule, 0, len(lines))
	errs := make([]string, 0)
	seen := make(map[string]struct{}, len(lines))

	for idx, rawLine := range lines {
		line := rawLine
		if hash := strings.IndexByte(line, '#'); hash >= 0 {
			line = line[:hash]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		// Strip optional scheme/path if user pasted a URL.
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
			if rest := line[strings.Index(line, "://")+3:]; rest != "" {
				if slash := strings.IndexByte(rest, '/'); slash >= 0 {
					rest = rest[:slash]
				}
				if h, _, splitErr := net.SplitHostPort(rest); splitErr == nil {
					rest = h
				}
				line = strings.TrimSpace(rest)
			}
		}

		var guessedType string
		if strings.Contains(line, "/") {
			guessedType = RuleTypeCIDR
		} else if _, err := netip.ParseAddr(line); err == nil {
			guessedType = RuleTypeCIDR
		} else if strings.HasPrefix(line, "*.") || strings.HasPrefix(line, ".") {
			guessedType = RuleTypeDomainSuffix
		} else if strings.Count(strings.TrimSuffix(line, "."), ".") <= 1 {
			// Bare apex domain like "openai.com" defaults to domain_suffix so both root and subdomains match.
			guessedType = RuleTypeDomainSuffix
		} else {
			guessedType = RuleTypeDomain
		}

		normType, normVal, err := NormalizeRoutingRule(guessedType, line)
		if err != nil {
			errs = append(errs, fmt.Sprintf("line %d (%q): %v", idx+1, rawLine, err))
			continue
		}
		key := normType + "|" + normVal
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		rules = append(rules, RoutingRule{
			Type:     normType,
			Value:    normVal,
			Outbound: outbound,
			Enabled:  true,
			Note:     note,
		})
	}
	return rules, errs
}

type cidrCompiledRule struct {
	prefix netip.Prefix
	rule   RoutingRule
}

type compiledRouter struct {
	revision        uint64
	defaultOutbound string
	exactDomains    map[string]RoutingRule
	suffixDomains   map[string]RoutingRule
	keywords        []RoutingRule
	cidrs           []cidrCompiledRule
}

func compileRouter(rules []RoutingRule, defaultOutbound string, rev uint64) *compiledRouter {
	if defaultOutbound == "" {
		defaultOutbound = DirectOutboundTag
	}
	cr := &compiledRouter{
		revision:        rev,
		defaultOutbound: defaultOutbound,
		exactDomains:    make(map[string]RoutingRule),
		suffixDomains:   make(map[string]RoutingRule),
		keywords:        make([]RoutingRule, 0),
		cidrs:           make([]cidrCompiledRule, 0),
	}

	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		normType, normVal, err := NormalizeRoutingRule(r.Type, r.Value)
		if err != nil {
			continue
		}
		r.Type = normType
		r.Value = normVal
		switch normType {
		case RuleTypeDomain:
			cr.exactDomains[normVal] = r
		case RuleTypeDomainSuffix:
			cr.suffixDomains[normVal] = r
		case RuleTypeDomainKeyword:
			cr.keywords = append(cr.keywords, r)
		case RuleTypeCIDR:
			if pfx, err := netip.ParsePrefix(normVal); err == nil {
				cr.cidrs = append(cr.cidrs, cidrCompiledRule{prefix: pfx, rule: r})
			}
		}
	}

	// Longest prefix wins for overlapping CIDR rules (stable sort preserves deterministic rule order).
	sort.SliceStable(cr.cidrs, func(i, j int) bool {
		return cr.cidrs[i].prefix.Bits() > cr.cidrs[j].prefix.Bits()
	})
	return cr
}

// RouteDecision describes the routing outcome for a target host or IP.
type RouteDecision struct {
	Target   string       `json:"target"`
	Outbound string       `json:"outbound"`
	Matched  bool         `json:"matched"`
	Rule     *RoutingRule `json:"rule,omitempty"`
	Revision uint64       `json:"revision"`
}

func (cr *compiledRouter) hasCIDRRules() bool {
	return cr != nil && len(cr.cidrs) > 0
}

func (cr *compiledRouter) matchDomain(host string) (RouteDecision, bool) {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return RouteDecision{Outbound: cr.defaultOutbound, Revision: cr.revision}, false
	}

	// 1. Exact domain match
	if r, ok := cr.exactDomains[h]; ok {
		rCopy := r
		return RouteDecision{Target: h, Outbound: r.Outbound, Matched: true, Rule: &rCopy, Revision: cr.revision}, true
	}

	// 2. Longest suffix match: test h, then strip left-most labels one by one.
	if len(cr.suffixDomains) > 0 {
		cand := h
		for {
			if r, ok := cr.suffixDomains[cand]; ok {
				rCopy := r
				return RouteDecision{Target: h, Outbound: r.Outbound, Matched: true, Rule: &rCopy, Revision: cr.revision}, true
			}
			dot := strings.IndexByte(cand, '.')
			if dot < 0 || dot == len(cand)-1 {
				break
			}
			cand = cand[dot+1:]
		}
	}

	// 3. Keyword match
	for _, r := range cr.keywords {
		if strings.Contains(h, r.Value) {
			rCopy := r
			return RouteDecision{Target: h, Outbound: r.Outbound, Matched: true, Rule: &rCopy, Revision: cr.revision}, true
		}
	}

	return RouteDecision{Target: h, Outbound: cr.defaultOutbound, Revision: cr.revision}, false
}

func (cr *compiledRouter) matchIP(addr netip.Addr) (RouteDecision, bool) {
	if !addr.IsValid() {
		return RouteDecision{Outbound: cr.defaultOutbound, Revision: cr.revision}, false
	}
	addr = addr.Unmap()
	for _, c := range cr.cidrs {
		if c.prefix.Contains(addr) {
			rCopy := c.rule
			return RouteDecision{Target: addr.String(), Outbound: c.rule.Outbound, Matched: true, Rule: &rCopy, Revision: cr.revision}, true
		}
	}
	return RouteDecision{Target: addr.String(), Outbound: cr.defaultOutbound, Revision: cr.revision}, false
}

// OutboundInfo is the sanitized, API-safe summary of a configured outbound (no passwords or private keys).
type OutboundInfo struct {
	Tag          string                 `json:"tag"`
	Type         string                 `json:"type"`
	Address      string                 `json:"address,omitempty"`
	ServerName   string                 `json:"server_name,omitempty"`
	AuthSummary  string                 `json:"auth_summary"`
	UDPPolicy    string                 `json:"udp_policy"`
	UDPMode      string                 `json:"udp_mode,omitempty"`
	BlockPrivate bool                   `json:"block_private"`
	DialTimeout  int                    `json:"dial_timeout,omitempty"`
	IsDefault    bool                   `json:"is_default"`
	RuleCount    int                    `json:"rule_count"`
	Traffic      OutboundTrafficSummary `json:"traffic"`
	LastProbe    *ProbeResult           `json:"last_probe,omitempty"`
}

type outboundCounter struct {
	upload          atomic.Uint64
	download        atomic.Uint64
	conns           atomic.Uint64
	pendingUpload   atomic.Uint64
	pendingDownload atomic.Uint64
	pendingConns    atomic.Uint64
}

func nextLocalMidnightUnix(now time.Time) int64 {
	y, m, d := now.Date()
	return time.Date(y, m, d+1, 0, 0, 0, 0, now.Location()).Unix()
}

// RouteManager coordinates outbound dialers, hot-reloadable routing rules, probing, and per-outbound counters.
type RouteManager struct {
	cfg             *Config
	db              *StatsDB
	direct          OutboundDialer
	defaultOutbound string
	maxHops         int
	resolveForCIDR  bool

	outbounds     map[string]OutboundDialer
	upstreamOrder []string
	upstreamCfgs  map[string]UpstreamConfig

	compiled atomic.Pointer[compiledRouter]
	reloadMu sync.Mutex
	rev      atomic.Uint64

	// In-memory rule fallback when StatsDB is nil (e.g. stats disabled or unit tests)
	memMu     sync.Mutex
	memRules  []RoutingRule
	memNextID int64

	// Per-outbound runtime traffic counters (rolled over at calendar midnight) and latest probe cache
	countersMu       sync.RWMutex
	statsDate        string
	nextMidnightUnix atomic.Int64
	counters         map[string]*outboundCounter
	pendingMu        sync.Mutex
	pendingFlush     map[string]map[string]OutboundTrafficSummary // date (YYYY-MM-DD) -> outboundTag -> delta
	probeMu      sync.RWMutex
	lastProbes   map[string]ProbeResult

	stopCh chan struct{}
	wg     sync.WaitGroup
}

// NewRouteManager builds all configured upstream dialers and compiles the initial routing table.
func NewRouteManager(cfg *Config, direct OutboundDialer, db *StatsDB) (*RouteManager, error) {
	if cfg == nil {
		return nil, errors.New("config is nil")
	}
	cfg.applyRoutingDefaults()

	now := time.Now()
	rm := &RouteManager{
		cfg:             cfg,
		db:              db,
		direct:          direct,
		defaultOutbound: cfg.Routing.DefaultOutbound,
		maxHops:         cfg.Routing.MaxHops,
		resolveForCIDR:  cfg.Routing.ResolveIPForCIDR,
		outbounds:       make(map[string]OutboundDialer, len(cfg.Upstreams)+1),
		upstreamOrder:   make([]string, 0, len(cfg.Upstreams)),
		upstreamCfgs:    make(map[string]UpstreamConfig, len(cfg.Upstreams)),
		statsDate:       now.Format("2006-01-02"),
		counters:        make(map[string]*outboundCounter, len(cfg.Upstreams)+1),
		pendingFlush:    make(map[string]map[string]OutboundTrafficSummary),
		lastProbes:      make(map[string]ProbeResult),
		stopCh:          make(chan struct{}),
		memNextID:       1,
	}
	rm.nextMidnightUnix.Store(nextLocalMidnightUnix(now))

	rm.outbounds[DirectOutboundTag] = direct
	rm.counters[DirectOutboundTag] = &outboundCounter{}

	// Build each configured upstream dialer
	for _, ucfg := range cfg.Upstreams {
		if !isValidOutboundTag(ucfg.Tag) {
			rm.closeUpstreamsOnly()
			return nil, fmt.Errorf("invalid upstream tag %q (allowed: 1-64 chars of a-z, A-Z, 0-9, '-', '_', '.')", ucfg.Tag)
		}
		if strings.EqualFold(ucfg.Tag, DirectOutboundTag) {
			rm.closeUpstreamsOnly()
			return nil, fmt.Errorf("upstream tag %q is reserved", DirectOutboundTag)
		}
		if _, dup := rm.outbounds[ucfg.Tag]; dup {
			rm.closeUpstreamsOnly()
			return nil, fmt.Errorf("duplicate upstream tag %q", ucfg.Tag)
		}
		if ucfg.Address == "" {
			rm.closeUpstreamsOnly()
			return nil, fmt.Errorf("upstream %q: address is required", ucfg.Tag)
		}

		var (
			dialer OutboundDialer
			err    error
		)
		switch ucfg.Type {
		case "socks5":
			dialer, err = newSOCKS5Dialer(ucfg)
		case "https-proxy":
			dialer, err = newHTTPSProxyDialer(ucfg)
		default:
			err = fmt.Errorf("unsupported upstream type %q (expected 'socks5' or 'https-proxy')", ucfg.Type)
		}
		if err != nil {
			rm.closeUpstreamsOnly()
			return nil, fmt.Errorf("init upstream %q: %w", ucfg.Tag, err)
		}

		rm.outbounds[ucfg.Tag] = dialer
		rm.upstreamOrder = append(rm.upstreamOrder, ucfg.Tag)
		rm.upstreamCfgs[ucfg.Tag] = ucfg
		rm.counters[ucfg.Tag] = &outboundCounter{}
	}

	if _, ok := rm.outbounds[rm.defaultOutbound]; !ok {
		rm.closeUpstreamsOnly()
		return nil, fmt.Errorf("routing.default_outbound %q is not defined", rm.defaultOutbound)
	}

	// Prepare optional seed rules from config.json
	seedRules := make([]RoutingRule, 0, len(cfg.Routing.Rules))
	for _, rc := range cfg.Routing.Rules {
		normType, normVal, err := NormalizeRoutingRule(rc.Type, rc.Value)
		if err != nil {
			log.Printf("[Router] Warning: skipping invalid config rule (%s=%q): %v", rc.Type, rc.Value, err)
			continue
		}
		outTag := strings.TrimSpace(rc.Outbound)
		if outTag == "" {
			log.Printf("[Router] Warning: skipping config rule %s=%q with empty outbound", normType, normVal)
			continue
		}
		if _, ok := rm.outbounds[outTag]; !ok {
			// Retain rule so matched traffic fails closed instead of silently leaking to default outbound.
			log.Printf("[Router] Warning: config rule %s=%q references unconfigured outbound %q (will fail-closed)", normType, normVal, outTag)
		}
		enabled := true
		if rc.Enabled != nil {
			enabled = *rc.Enabled
		}
		seedRules = append(seedRules, RoutingRule{
			Type:     normType,
			Value:    normVal,
			Outbound: outTag,
			Enabled:  enabled,
			Note:     strings.TrimSpace(rc.Note),
		})
	}

	if rm.db != nil {
		if err := rm.db.SeedRoutingRulesFromConfig(seedRules); err != nil {
			log.Printf("[Router] Warning: failed to seed routing rules: %v", err)
		}
		// Seed today's persisted outbound counters into runtime counters
		if todayStats, err := rm.db.GetTodayOutboundStats(); err == nil {
			for tag, st := range todayStats {
				c := rm.getOrCreateCounter(tag)
				c.upload.Store(st.Upload)
				c.download.Store(st.Download)
				c.conns.Store(st.ConnCount)
			}
		}
		rm.wg.Add(1)
		go rm.flushLoop()
	} else {
		now := time.Now().Format("2006-01-02 15:04:05")
		for _, r := range seedRules {
			r.ID = rm.memNextID
			rm.memNextID++
			r.CreatedAt = now
			r.UpdatedAt = now
			rm.memRules = append(rm.memRules, r)
		}
	}

	if _, err := rm.ReloadRules(); err != nil {
		rm.Close()
		return nil, err
	}

	return rm, nil
}

func (rm *RouteManager) closeUpstreamsOnly() {
	for tag, d := range rm.outbounds {
		if tag == DirectOutboundTag || d == nil {
			continue
		}
		_ = d.Close()
	}
}

// Close shuts down background counter flushing and closes all upstream dialers (not direct).
func (rm *RouteManager) Close() error {
	if rm == nil {
		return nil
	}
	select {
	case <-rm.stopCh:
	default:
		close(rm.stopCh)
	}
	rm.wg.Wait()
	rm.flushPendingOutboundStats()
	rm.closeUpstreamsOnly()
	return nil
}

func (rm *RouteManager) flushLoop() {
	defer rm.wg.Done()
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-rm.stopCh:
			return
		case <-ticker.C:
			rm.flushPendingOutboundStats()
		}
	}
}

func (rm *RouteManager) drainCountersToPendingLocked(date string) {
	if rm.db == nil || date == "" {
		return
	}
	var bucket map[string]OutboundTrafficSummary
	for tag, c := range rm.counters {
		up := c.pendingUpload.Swap(0)
		down := c.pendingDownload.Swap(0)
		conns := c.pendingConns.Swap(0)
		if up == 0 && down == 0 && conns == 0 {
			continue
		}
		if bucket == nil {
			bucket = make(map[string]OutboundTrafficSummary, len(rm.counters))
		}
		bucket[tag] = OutboundTrafficSummary{Upload: up, Download: down, ConnCount: conns}
	}
	if len(bucket) == 0 {
		return
	}
	rm.pendingMu.Lock()
	dst := rm.pendingFlush[date]
	if dst == nil {
		dst = make(map[string]OutboundTrafficSummary, len(bucket))
		rm.pendingFlush[date] = dst
	}
	for tag, d := range bucket {
		cur := dst[tag]
		cur.Upload += d.Upload
		cur.Download += d.Download
		cur.ConnCount += d.ConnCount
		dst[tag] = cur
	}
	rm.pendingMu.Unlock()
}

func (rm *RouteManager) flushPendingOutboundStats() {
	if rm.db == nil {
		return
	}
	// Drain lock-free atomic deltas from current day counters before flushing.
	rm.countersMu.RLock()
	rm.drainCountersToPendingLocked(rm.statsDate)
	rm.countersMu.RUnlock()

	rm.pendingMu.Lock()
	if len(rm.pendingFlush) == 0 {
		rm.pendingMu.Unlock()
		return
	}
	byDate := rm.pendingFlush
	rm.pendingFlush = make(map[string]map[string]OutboundTrafficSummary)
	rm.pendingMu.Unlock()

	for date, deltas := range byDate {
		if err := rm.db.UpsertDailyOutboundStats(date, deltas); err != nil {
			log.Printf("[Router] Warning: failed to flush daily outbound stats for %s (re-queueing): %v", date, err)
			rm.pendingMu.Lock()
			bucket := rm.pendingFlush[date]
			if bucket == nil {
				bucket = make(map[string]OutboundTrafficSummary, len(deltas))
				rm.pendingFlush[date] = bucket
			}
			for tag, d := range deltas {
				cur := bucket[tag]
				cur.Upload += d.Upload
				cur.Download += d.Download
				cur.ConnCount += d.ConnCount
				bucket[tag] = cur
			}
			rm.pendingMu.Unlock()
		}
	}
}

func (rm *RouteManager) ensureTodayCountersLocked(now time.Time) {
	today := now.Format("2006-01-02")
	if rm.statsDate == today {
		rm.nextMidnightUnix.Store(nextLocalMidnightUnix(now))
		return
	}
	// Preserve any unflushed atomic deltas from the previous calendar date before resetting.
	rm.drainCountersToPendingLocked(rm.statsDate)
	rm.statsDate = today
	rm.nextMidnightUnix.Store(nextLocalMidnightUnix(now))
	rm.counters = make(map[string]*outboundCounter, len(rm.outbounds))
	for tag := range rm.outbounds {
		rm.counters[tag] = &outboundCounter{}
	}
}

func (rm *RouteManager) getOrCreateCounter(tag string) *outboundCounter {
	nowUnix := time.Now().Unix()
	if nowUnix < rm.nextMidnightUnix.Load() {
		rm.countersMu.RLock()
		if c, ok := rm.counters[tag]; ok {
			rm.countersMu.RUnlock()
			return c
		}
		rm.countersMu.RUnlock()
	}

	now := time.Now()
	rm.countersMu.Lock()
	defer rm.countersMu.Unlock()
	rm.ensureTodayCountersLocked(now)
	if c, ok := rm.counters[tag]; ok {
		return c
	}
	c := &outboundCounter{}
	rm.counters[tag] = c
	return c
}

// RecordTraffic adds upload/download bytes and optional connection count for an outbound tag,
// bucketed by the recording calendar date using lock-free atomic counters on the hot path.
func (rm *RouteManager) RecordTraffic(tag string, upload, download, conns uint64) {
	if rm == nil || (upload == 0 && download == 0 && conns == 0) {
		return
	}
	if tag == "" {
		tag = DirectOutboundTag
	}
	c := rm.getOrCreateCounter(tag)
	if upload > 0 {
		c.upload.Add(upload)
		if rm.db != nil {
			c.pendingUpload.Add(upload)
		}
	}
	if download > 0 {
		c.download.Add(download)
		if rm.db != nil {
			c.pendingDownload.Add(download)
		}
	}
	if conns > 0 {
		c.conns.Add(conns)
		if rm.db != nil {
			c.pendingConns.Add(conns)
		}
	}
}

// MaxHops returns the maximum allowed cascade hop count for https-proxy forwarding.
func (rm *RouteManager) MaxHops() int {
	if rm == nil || rm.maxHops <= 0 {
		return 3
	}
	return rm.maxHops
}

// Revision returns the revision of the currently published compiled routing snapshot.
func (rm *RouteManager) Revision() uint64 {
	if rm == nil {
		return 0
	}
	if cr := rm.compiled.Load(); cr != nil {
		return cr.revision
	}
	return 0
}

// HasUpstreams reports whether any non-direct upstreams are configured.
func (rm *RouteManager) HasUpstreams() bool {
	return rm != nil && len(rm.upstreamOrder) > 0
}

// HasOutbound checks if an outbound tag exists (including "direct").
func (rm *RouteManager) HasOutbound(tag string) bool {
	if rm == nil {
		return tag == DirectOutboundTag
	}
	_, ok := rm.outbounds[tag]
	return ok
}

// GetOutbound returns the dialer for the given tag.
func (rm *RouteManager) GetOutbound(tag string) (OutboundDialer, bool) {
	if rm == nil {
		return nil, false
	}
	d, ok := rm.outbounds[tag]
	return d, ok
}

// DirectDialer returns the underlying direct OutboundDialer.
func (rm *RouteManager) DirectDialer() OutboundDialer {
	if rm == nil {
		return nil
	}
	return rm.direct
}

// HasCIDRRules reports whether the active compiled routing table has any enabled CIDR rules.
func (rm *RouteManager) HasCIDRRules() bool {
	if rm == nil {
		return false
	}
	cr := rm.compiled.Load()
	return cr != nil && cr.hasCIDRRules()
}

// ResolveIPForCIDR reports whether domain targets should be DNS-resolved locally to check CIDR rules.
func (rm *RouteManager) ResolveIPForCIDR() bool {
	return rm != nil && rm.resolveForCIDR
}

// Match routes a target host (domain or IP string) without doing DNS I/O.
func (rm *RouteManager) Match(host string) RouteDecision {
	if rm == nil {
		return RouteDecision{Target: host, Outbound: DirectOutboundTag}
	}
	cr := rm.compiled.Load()
	if cr == nil {
		return RouteDecision{Target: host, Outbound: rm.defaultOutbound}
	}

	clean := strings.TrimSpace(host)
	clean = strings.TrimPrefix(clean, "[")
	clean = strings.TrimSuffix(clean, "]")

	if addr, err := netip.ParseAddr(clean); err == nil {
		dec, _ := cr.matchIP(addr)
		return dec
	}
	dec, _ := cr.matchDomain(clean)
	return dec
}

// MatchIP checks only CIDR rules against a resolved or literal IP.
func (rm *RouteManager) MatchIP(ip net.IP) (RouteDecision, bool) {
	if rm == nil || ip == nil {
		return RouteDecision{Outbound: DirectOutboundTag}, false
	}
	cr := rm.compiled.Load()
	if cr == nil {
		return RouteDecision{Outbound: rm.defaultOutbound}, false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return RouteDecision{Outbound: cr.defaultOutbound}, false
	}
	return cr.matchIP(addr)
}

// MatchWithResolver matches a target host and, when resolve_ip_for_cidr is enabled and
// no domain rule matched while CIDR rules exist, performs DNS resolution to check CIDR rules.
func (rm *RouteManager) MatchWithResolver(ctx context.Context, host string, resolver OutboundDialer) (RouteDecision, net.IP) {
	dec := rm.Match(host)
	if rm == nil || dec.Matched || net.ParseIP(host) != nil {
		return dec, nil
	}
	if !rm.ResolveIPForCIDR() || !rm.HasCIDRRules() {
		return dec, nil
	}
	if resolver == nil {
		resolver = rm.direct
	}
	if resolver == nil {
		return dec, nil
	}
	resolved, err := resolver.ResolveUDPAddr(ctx, host, 443)
	if err != nil || resolved == nil || resolved.IP == nil {
		return dec, nil
	}
	if ipDec, ok := rm.MatchIP(resolved.IP); ok {
		ipDec.Target = dec.Target
		return ipDec, resolved.IP
	}
	return dec, resolved.IP
}

// ReloadRules reloads routing rules from SQLite (or in-memory store) and atomically swaps the compiled router.
// Reloads are serialized so concurrent updates can never publish an older snapshot over a newer one.
func (rm *RouteManager) ReloadRules() (uint64, error) {
	rm.reloadMu.Lock()
	defer rm.reloadMu.Unlock()

	rules, err := rm.ListRules()
	if err != nil {
		return 0, err
	}
	// Keep ALL enabled rules (even those referencing a removed/unconfigured outbound) so matching
	// traffic fails closed via GetOutbound instead of silently leaking to direct.
	for _, r := range rules {
		if r.Enabled {
			if _, ok := rm.outbounds[r.Outbound]; !ok {
				log.Printf("[Router] Warning: enabled rule %s=%q references unconfigured outbound %q (matched traffic will fail-closed)",
					r.Type, r.Value, r.Outbound)
			}
		}
	}
	var nextRev uint64 = 1
	if cur := rm.compiled.Load(); cur != nil {
		nextRev = cur.revision + 1
	}
	cr := compileRouter(rules, rm.defaultOutbound, nextRev)
	rm.compiled.Store(cr)
	rm.rev.Store(nextRev)
	return nextRev, nil
}

// ListRules returns all configured routing rules.
func (rm *RouteManager) ListRules() ([]RoutingRule, error) {
	if rm.db != nil {
		return rm.db.ListRoutingRules()
	}
	rm.memMu.Lock()
	defer rm.memMu.Unlock()
	out := make([]RoutingRule, len(rm.memRules))
	copy(out, rm.memRules)
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out, nil
}

// CreateRule validates, persists, and hot-reloads a single routing rule.
func (rm *RouteManager) CreateRule(ruleType, value, outbound, note string, enabled bool) (*RoutingRule, uint64, error) {
	normType, normVal, err := NormalizeRoutingRule(ruleType, value)
	if err != nil {
		return nil, 0, err
	}
	outbound = strings.TrimSpace(outbound)
	if !rm.HasOutbound(outbound) {
		return nil, 0, fmt.Errorf("unknown outbound %q", outbound)
	}
	note = strings.TrimSpace(note)
	if len(note) > maxRuleNoteLen {
		return nil, 0, fmt.Errorf("note exceeds max length %d", maxRuleNoteLen)
	}
	r := RoutingRule{
		Type:     normType,
		Value:    normVal,
		Outbound: outbound,
		Enabled:  enabled,
		Note:     note,
	}

	var created *RoutingRule
	if rm.db != nil {
		created, err = rm.db.CreateRoutingRule(r)
		if err != nil {
			return nil, 0, err
		}
	} else {
		rm.memMu.Lock()
		for _, existing := range rm.memRules {
			if existing.Type == r.Type && existing.Value == r.Value {
				rm.memMu.Unlock()
				return nil, 0, fmt.Errorf("rule %s:%s already exists", r.Type, r.Value)
			}
		}
		now := time.Now().Format("2006-01-02 15:04:05")
		r.ID = rm.memNextID
		rm.memNextID++
		r.CreatedAt = now
		r.UpdatedAt = now
		rm.memRules = append(rm.memRules, r)
		cp := r
		created = &cp
		rm.memMu.Unlock()
	}

	rev, err := rm.ReloadRules()
	if err != nil {
		return created, 0, err
	}
	return created, rev, nil
}

// UpdateRule updates an existing rule by ID and hot-reloads the router.
// Optional expectedUpdatedAt enables optimistic concurrency control against lost updates.
func (rm *RouteManager) UpdateRule(id int64, ruleType, value, outbound, note string, enabled bool, expectedUpdatedAt ...string) (*RoutingRule, uint64, error) {
	normType, normVal, err := NormalizeRoutingRule(ruleType, value)
	if err != nil {
		return nil, 0, err
	}
	note = strings.TrimSpace(note)
	if len(note) > maxRuleNoteLen {
		return nil, 0, fmt.Errorf("note exceeds max length %d", maxRuleNoteLen)
	}
	outbound = strings.TrimSpace(outbound)
	if !rm.HasOutbound(outbound) {
		// Allow disabling an existing rule that references a removed/unconfigured outbound without forcing an outbound change.
		allowUnconfigured := false
		if !enabled {
			if rules, lerr := rm.ListRules(); lerr == nil {
				for _, ex := range rules {
					if ex.ID == id && ex.Outbound == outbound {
						allowUnconfigured = true
						break
					}
				}
			}
		}
		if !allowUnconfigured {
			return nil, 0, fmt.Errorf("unknown outbound %q", outbound)
		}
	}
	expected := ""
	if len(expectedUpdatedAt) > 0 {
		expected = strings.TrimSpace(expectedUpdatedAt[0])
	}
	r := RoutingRule{
		ID:       id,
		Type:     normType,
		Value:    normVal,
		Outbound: outbound,
		Enabled:  enabled,
		Note:     note,
	}

	var updated *RoutingRule
	if rm.db != nil {
		updated, err = rm.db.UpdateRoutingRule(r, expected)
		if err != nil {
			return nil, 0, err
		}
	} else {
		rm.memMu.Lock()
		for _, existing := range rm.memRules {
			if existing.ID != id && existing.Type == r.Type && existing.Value == r.Value {
				rm.memMu.Unlock()
				return nil, 0, fmt.Errorf("rule %s:%s already exists", r.Type, r.Value)
			}
		}
		found := false
		for i := range rm.memRules {
			if rm.memRules[i].ID == id {
				if expected != "" && rm.memRules[i].UpdatedAt != expected {
					rm.memMu.Unlock()
					return nil, 0, fmt.Errorf("%w: rule was modified concurrently, please refresh", ErrRoutingRuleConflict)
				}
				r.CreatedAt = rm.memRules[i].CreatedAt
				r.UpdatedAt = time.Now().Format("2006-01-02 15:04:05")
				rm.memRules[i] = r
				cp := r
				updated = &cp
				found = true
				break
			}
		}
		rm.memMu.Unlock()
		if !found {
			return nil, 0, errors.New("rule not found")
		}
	}

	rev, err := rm.ReloadRules()
	if err != nil {
		return updated, 0, err
	}
	return updated, rev, nil
}

// DeleteRule removes a rule by ID and hot-reloads the router.
func (rm *RouteManager) DeleteRule(id int64) (bool, uint64, error) {
	var deleted bool
	var err error
	if rm.db != nil {
		deleted, err = rm.db.DeleteRoutingRule(id)
		if err != nil {
			return false, 0, err
		}
	} else {
		rm.memMu.Lock()
		for i := range rm.memRules {
			if rm.memRules[i].ID == id {
				rm.memRules = append(rm.memRules[:i], rm.memRules[i+1:]...)
				deleted = true
				break
			}
		}
		rm.memMu.Unlock()
	}

	rev, err := rm.ReloadRules()
	return deleted, rev, err
}

// BatchImportRules parses raw text lines, inserts valid non-duplicate rules, and hot-reloads.
func (rm *RouteManager) BatchImportRules(raw, outbound, note string) (inserted int, skipped int, parseErrors []string, rev uint64, err error) {
	outbound = strings.TrimSpace(outbound)
	if !rm.HasOutbound(outbound) {
		return 0, 0, nil, 0, fmt.Errorf("unknown outbound %q", outbound)
	}
	rules, parseErrors := ParseBatchRoutingInput(raw, outbound, strings.TrimSpace(note))
	if len(rules) == 0 {
		return 0, 0, parseErrors, rm.Revision(), nil
	}

	if rm.db != nil {
		inserted, skipped, err = rm.db.BatchInsertRoutingRules(rules)
		if err != nil {
			return 0, 0, parseErrors, 0, err
		}
	} else {
		rm.memMu.Lock()
		now := time.Now().Format("2006-01-02 15:04:05")
		for _, r := range rules {
			dup := false
			for _, ex := range rm.memRules {
				if ex.Type == r.Type && ex.Value == r.Value {
					dup = true
					break
				}
			}
			if dup {
				skipped++
				continue
			}
			r.ID = rm.memNextID
			rm.memNextID++
			r.CreatedAt = now
			r.UpdatedAt = now
			rm.memRules = append(rm.memRules, r)
			inserted++
		}
		rm.memMu.Unlock()
	}

	rev, err = rm.ReloadRules()
	return inserted, skipped, parseErrors, rev, err
}

// ListOutbounds returns sanitized metadata + live counters + rule counts for all outbounds.
func (rm *RouteManager) ListOutbounds() []OutboundInfo {
	rules, _ := rm.ListRules()
	ruleCounts := make(map[string]int)
	for _, r := range rules {
		if r.Enabled {
			ruleCounts[r.Outbound]++
		}
	}

	rm.probeMu.RLock()
	probesCopy := make(map[string]ProbeResult, len(rm.lastProbes))
	for k, v := range rm.lastProbes {
		probesCopy[k] = v
	}
	rm.probeMu.RUnlock()

	getTraffic := func(tag string) OutboundTrafficSummary {
		c := rm.getOrCreateCounter(tag)
		return OutboundTrafficSummary{
			Upload:    c.upload.Load(),
			Download:  c.download.Load(),
			ConnCount: c.conns.Load(),
		}
	}

	out := make([]OutboundInfo, 0, len(rm.upstreamOrder)+1)
	for _, tag := range rm.upstreamOrder {
		ucfg := rm.upstreamCfgs[tag]
		info := OutboundInfo{
			Tag:          ucfg.Tag,
			Type:         ucfg.Type,
			Address:      ucfg.Address,
			ServerName:   ucfg.ServerName,
			AuthSummary:  maskUpstreamAuth(ucfg),
			UDPPolicy:    ucfg.UDPPolicy,
			UDPMode:      ucfg.UDPMode,
			BlockPrivate: ucfg.BlockPrivate == nil || *ucfg.BlockPrivate,
			DialTimeout:  ucfg.DialTimeout,
			IsDefault:    rm.defaultOutbound == ucfg.Tag,
			RuleCount:    ruleCounts[ucfg.Tag],
			Traffic:      getTraffic(ucfg.Tag),
		}
		if pr, ok := probesCopy[tag]; ok {
			prCopy := pr
			info.LastProbe = &prCopy
		}
		out = append(out, info)
	}

	// Built-in direct outbound
	out = append(out, OutboundInfo{
		Tag:          DirectOutboundTag,
		Type:         "direct",
		Address:      "system",
		AuthSummary:  "本机直连",
		UDPPolicy:    "proxy",
		UDPMode:      "system",
		BlockPrivate: !rm.cfg.Server.HTTP3.AllowPrivateUDP,
		IsDefault:    rm.defaultOutbound == DirectOutboundTag,
		RuleCount:    ruleCounts[DirectOutboundTag],
		Traffic:      getTraffic(DirectOutboundTag),
	})

	return out
}

func maskUpstreamAuth(ucfg UpstreamConfig) string {
	switch ucfg.Type {
	case "socks5":
		if ucfg.Username == "" && ucfg.Password == "" {
			return "无认证 (No Auth)"
		}
		runes := []rune(ucfg.Username)
		u := ucfg.Username
		if len(runes) > 4 {
			u = string(runes[:4]) + "***"
		} else if len(runes) > 0 {
			u = string(runes[:1]) + "***"
		}
		return u + " / ••••••••"
	case "https-proxy":
		if ucfg.CertPath != "" {
			parts := strings.Split(ucfg.CertPath, "/")
			return "mTLS (" + parts[len(parts)-1] + ")"
		}
		return "TLS"
	default:
		return "—"
	}
}

// ProbeOutbound executes a live TCP + UDP connectivity probe for the specified upstream.
func (rm *RouteManager) ProbeOutbound(ctx context.Context, tag string) (ProbeResult, error) {
	d, ok := rm.outbounds[tag]
	if !ok {
		return ProbeResult{}, fmt.Errorf("unknown outbound %q", tag)
	}
	if tag == DirectOutboundTag {
		res := ProbeResult{
			Tag:       DirectOutboundTag,
			Type:      "direct",
			TCPOK:     true,
			UDPOK:     true,
			UDPPolicy: UDPPolicyProxy,
			Detail:    "local direct outbound ready",
			CheckedAt: time.Now().Format("15:04:05"),
		}
		return res, nil
	}
	prober, ok := d.(ProbableOutbound)
	if !ok {
		return ProbeResult{}, fmt.Errorf("outbound %q does not support probing", tag)
	}
	probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	res := prober.Probe(probeCtx)
	rm.probeMu.Lock()
	rm.lastProbes[tag] = res
	rm.probeMu.Unlock()
	return res, nil
}

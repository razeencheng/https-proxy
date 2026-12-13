package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
)

// HTTP3Config controls the HTTP/3 MASQUE UDP proxy server.
type HTTP3Config struct {
	Enabled            *bool  `json:"enabled,omitempty"`              // Enable HTTP/3 MASQUE listener on server.port/udp (default true)
	CongestionControl  string `json:"congestion_control,omitempty"`   // "bbr" (default) or "reno"
	BBRProfile         string `json:"bbr_profile,omitempty"`          // "high-loss" (default), "standard", "conservative", or "aggressive"
	InitialPacketSize  uint16 `json:"initial_packet_size,omitempty"`  // Outer QUIC initial packet size (default 1440, safe for PPPoE MTU 1492)
	DisablePMTUD       *bool  `json:"disable_pmtud,omitempty"`        // Disable QUIC PMTUD on lossy/PPPoE links (default true)
	UDPIdleTimeout     int    `json:"udp_idle_timeout,omitempty"`     // Idle timeout in seconds for UDP sessions (default 120)
	AllowPrivateUDP    bool   `json:"allow_private_udp,omitempty"`    // Allow UDP forwarding to private/loopback IPs (default false)
	MaxIncomingStreams int64  `json:"max_incoming_streams,omitempty"` // Max concurrent HTTP/3 streams per QUIC conn (default 1024)
	EnableTCPConnect   *bool  `json:"enable_tcp_connect,omitempty"`   // Enable RFC 9114 HTTP/3 TCP CONNECT tunneling (default true)
}

// ServerConfig contains the server configuration
type ServerConfig struct {
	Port         int    `json:"port"`
	LogLevel     string `json:"log_level,omitempty"`     // "error", "warn" (default), "info", or "debug"
	EnableHTTP2  *bool  `json:"enable_http2,omitempty"`  // Enable HTTP/2 CONNECT multiplexing alongside HTTP/1.1 (default true)
	Certificates struct {
		CertPath string `json:"cert_path"`
		KeyPath  string `json:"key_path"`
		CAPath   string `json:"ca_path"`
	} `json:"certificates"`
	Performance struct {
		BufferSize         int  `json:"buffer_size"`          // 缓冲区大小，以字节为单位
		TCPKeepAlive       int  `json:"tcp_keep_alive"`       // TCP KeepAlive时间，以秒为单位
		ReadBufferSize     int  `json:"read_buffer_size"`     // TCP读缓冲区大小
		WriteBufferSize    int  `json:"write_buffer_size"`    // TCP写缓冲区大小
		MaxConcurrentConns int  `json:"max_concurrent_conns"` // 最大并发连接数
		EnableCompression  bool `json:"enable_compression"`   // 是否启用压缩
		NoDelay            bool `json:"no_delay"`             // 是否禁用Nagle算法
	} `json:"performance"`
	HTTP3 HTTP3Config `json:"http3,omitempty"`
}

// ProxyConfig contains the proxy settings
type ProxyConfig struct {
	DefaultSite string `json:"default_site"`
	Enabled     bool   `json:"enabled"`
}

// OutboundConfig controls how the proxy dials target servers.
type OutboundConfig struct {
	DNSServers []string `json:"dns_servers,omitempty"` // Optional DNS servers for resolving target hosts
}

// UpstreamConfig defines a named upstream proxy outbound (SOCKS5 residential proxy
// or a cascaded https-proxy instance).
type UpstreamConfig struct {
	Tag                string `json:"tag"`                            // Unique outbound identifier (cannot be "direct")
	Type               string `json:"type"`                           // "socks5" or "https-proxy"
	Address            string `json:"address"`                        // Upstream host:port
	Username           string `json:"username,omitempty"`             // SOCKS5 username
	Password           string `json:"password,omitempty"`             // SOCKS5 password
	ServerName         string `json:"server_name,omitempty"`          // https-proxy TLS SNI (defaults to host from Address)
	CertPath           string `json:"cert_path,omitempty"`            // https-proxy mTLS client certificate path
	KeyPath            string `json:"key_path,omitempty"`             // https-proxy mTLS client key path
	CAPath             string `json:"ca_path,omitempty"`              // https-proxy CA certificate path
	InsecureSkipVerify bool   `json:"insecure_skip_verify,omitempty"` // https-proxy skip server TLS verification
	UDPPolicy          string `json:"udp_policy,omitempty"`           // "proxy" (default) or "reject"
	UDPMode            string `json:"udp_mode,omitempty"`             // https-proxy UDP mode: "masque-bind" (default, only supported mode)
	DialTimeout        int    `json:"dial_timeout,omitempty"`         // Dial timeout in seconds (default 15)
	BlockPrivate       *bool  `json:"block_private,omitempty"`        // Block private/loopback targets via upstream (default true)
	PipelineHandshake  *bool  `json:"pipeline_handshake,omitempty"`   // SOCKS5 full handshake pipelining (default true)
	IdlePoolSize       int    `json:"idle_pool_size,omitempty"`       // SOCKS5 lazy pre-auth warm pool max size (default 8, <0 disables)
	IdlePoolTTL        int    `json:"idle_pool_ttl_seconds,omitempty"` // SOCKS5 idle warm conn TTL in seconds (default 15)
}

// RoutingRuleConfig defines a static/seed routing rule in config.json.
type RoutingRuleConfig struct {
	Type     string `json:"type"`              // "domain", "domain_suffix", "domain_keyword", or "cidr"
	Value    string `json:"value"`             // Domain, suffix, keyword, IP, or CIDR
	Outbound string `json:"outbound"`          // Target upstream tag (or "direct")
	Enabled  *bool  `json:"enabled,omitempty"` // Default true
	Note     string `json:"note,omitempty"`
}

// RoutingConfig controls outbound routing and cascade loop protection.
type RoutingConfig struct {
	DefaultOutbound  string              `json:"default_outbound,omitempty"`    // Default "direct"
	MaxHops          int                 `json:"max_hops,omitempty"`            // Max cascade hops for https-proxy forwarding (default 3)
	ResolveIPForCIDR bool                `json:"resolve_ip_for_cidr,omitempty"` // Resolve domain DNS locally to match CIDR rules if no domain rule hit
	Rules            []RoutingRuleConfig `json:"rules,omitempty"`               // Optional seed rules imported on first run when DB rules are empty
}

// StatsConfig contains statistics settings
type StatsConfig struct {
	Enabled       bool   `json:"enabled"`
	FilePath      string `json:"file_path"`           // Legacy JSON path (for migration)
	DBPath        string `json:"db_path"`             // SQLite database path
	SavePeriod    int    `json:"save_period_seconds"` // Legacy; now controls flush interval
	FlushInterval int    `json:"flush_interval_seconds"`
	Retention     struct {
		MinuteStatsDays int `json:"minute_stats_days"`
		HourlyStatsDays int `json:"hourly_stats_days"`
		DailyStatsDays  int `json:"daily_stats_days"`
	} `json:"retention"`
}

// GeoIPConfig contains GeoIP lookup settings
type GeoIPConfig struct {
	Enabled bool   `json:"enabled"`
	DBPath  string `json:"db_path"`
}

// AdminConfig contains admin panel settings
type AdminConfig struct {
	Port       int    `json:"port"`
	Enabled    bool   `json:"enabled"`
	Language   string `json:"language"` // "en" for English, "zh" for Chinese
	Interfaces struct {
		Web bool `json:"web"`
		API bool `json:"api"`
	} `json:"interfaces"`
	Certificates *struct {
		// Admin panel can specify its own certificate configuration
		// If not specified, it will use the server's certificates
		CertPath string `json:"cert_path"`
		KeyPath  string `json:"key_path"`
		CAPath   string `json:"ca_path"`
	} `json:"certificates,omitempty"`
}

// Config represents the application configuration
type Config struct {
	Server    ServerConfig     `json:"server"`
	Proxy     ProxyConfig      `json:"proxy"`
	Outbound  OutboundConfig   `json:"outbound"`
	Upstreams []UpstreamConfig `json:"upstreams,omitempty"`
	Routing   RoutingConfig    `json:"routing,omitempty"`
	Stats     StatsConfig      `json:"stats"`
	Admin     AdminConfig      `json:"admin"`
	GeoIP     GeoIPConfig      `json:"geoip"`
}

// LoadConfig loads the configuration from a file
func LoadConfig() (*Config, error) {
	configPath := flag.String("config", "config.json", "Path to configuration file")
	help := flag.Bool("help", false, "Show help")
	showVersion := flag.Bool("version", false, "Show version")
	statsEnabled := flag.Bool("stats", false, "Enable statistics collection (overrides config file)")
	statsPath := flag.String("stats-path", "", "Path to statistics file (overrides config file)")
	serverPort := flag.Int("port", 0, "Server port (overrides config file)")
	adminEnabled := flag.Bool("admin", false, "Enable admin panel (overrides config file)")
	adminPort := flag.Int("admin-port", 0, "Admin panel port (overrides config file)")
	language := flag.String("language", "", "Admin panel language (en/zh)")

	flag.Parse()

	if *help {
		flag.Usage()
		os.Exit(0)
	}

	if *showVersion {
		fmt.Println("HTTPS Proxy version 1.0.0")
		os.Exit(0)
	}

	// Load the configuration file
	data, err := os.ReadFile(*configPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %v", err)
	}

	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config file: %v", err)
	}

	// Override configuration with command line arguments if provided
	if *serverPort > 0 {
		cfg.Server.Port = *serverPort
	}

	if *statsEnabled {
		cfg.Stats.Enabled = true
	}

	if *statsPath != "" {
		cfg.Stats.FilePath = *statsPath
	}

	if *adminEnabled {
		cfg.Admin.Enabled = true
	}

	if *adminPort > 0 {
		cfg.Admin.Port = *adminPort
	}

	if *language != "" {
		cfg.Admin.Language = *language
	}

	// Set default values if not specified
	if cfg.Server.Port == 0 {
		cfg.Server.Port = 8443
	}
	cfg.Server.LogLevel = strings.ToLower(strings.TrimSpace(cfg.Server.LogLevel))
	if cfg.Server.LogLevel == "" {
		cfg.Server.LogLevel = "warn"
	}
	if cfg.Server.EnableHTTP2 == nil {
		enableH2 := true
		cfg.Server.EnableHTTP2 = &enableH2
	}

	// Admin panel default settings
	if cfg.Admin.Enabled && cfg.Admin.Port == 0 {
		cfg.Admin.Port = 9444 // Default port 9444
	}

	if cfg.Admin.Enabled && !cfg.Admin.Interfaces.Web && !cfg.Admin.Interfaces.API {
		// Default enable web interface
		cfg.Admin.Interfaces.Web = true
	}

	// Set default language to English if not specified
	if cfg.Admin.Language == "" {
		cfg.Admin.Language = "en"
	}

	// Stats defaults
	if cfg.Stats.Enabled && cfg.Stats.DBPath == "" {
		cfg.Stats.DBPath = "./stats/proxy_stats.db"
	}
	if cfg.Stats.FlushInterval <= 0 {
		if cfg.Stats.SavePeriod > 0 {
			cfg.Stats.FlushInterval = cfg.Stats.SavePeriod
		} else {
			cfg.Stats.FlushInterval = 30
		}
	}
	if cfg.Stats.Retention.MinuteStatsDays <= 0 {
		cfg.Stats.Retention.MinuteStatsDays = 7
	}
	if cfg.Stats.Retention.HourlyStatsDays <= 0 {
		cfg.Stats.Retention.HourlyStatsDays = 90
	}
	if cfg.Stats.Retention.DailyStatsDays <= 0 {
		cfg.Stats.Retention.DailyStatsDays = 90
	}

	cfg.applyOutboundDefaults()
	cfg.applyHTTP3Defaults()
	cfg.applyRoutingDefaults()

	return &cfg, nil
}

// applyRoutingDefaults normalizes routing and upstream proxy settings with safe defaults.
func (cfg *Config) applyRoutingDefaults() {
	cfg.Routing.DefaultOutbound = strings.TrimSpace(cfg.Routing.DefaultOutbound)
	if cfg.Routing.DefaultOutbound == "" {
		cfg.Routing.DefaultOutbound = "direct"
	}
	if cfg.Routing.MaxHops <= 0 {
		cfg.Routing.MaxHops = 3
	}
	for i := range cfg.Upstreams {
		u := &cfg.Upstreams[i]
		u.Tag = strings.TrimSpace(u.Tag)
		u.Type = strings.ToLower(strings.TrimSpace(u.Type))
		u.Address = strings.TrimSpace(u.Address)
		u.ServerName = strings.TrimSpace(u.ServerName)
		u.UDPPolicy = strings.ToLower(strings.TrimSpace(u.UDPPolicy))
		if u.UDPPolicy == "" {
			u.UDPPolicy = "proxy"
		}
		u.UDPMode = strings.ToLower(strings.TrimSpace(u.UDPMode))
		if u.UDPMode == "" {
			u.UDPMode = "masque-bind"
		}
		if u.DialTimeout <= 0 {
			u.DialTimeout = 15
		}
		if u.BlockPrivate == nil {
			block := true
			u.BlockPrivate = &block
		}
		if u.Type == "socks5" {
			if u.PipelineHandshake == nil {
				pipe := true
				u.PipelineHandshake = &pipe
			}
			if u.IdlePoolSize == 0 {
				u.IdlePoolSize = 8
			}
			if u.IdlePoolTTL <= 0 {
				u.IdlePoolTTL = 15
			}
		}
	}
}

// applyHTTP3Defaults fills missing HTTP/3 MASQUE settings with safe defaults.
func (cfg *Config) applyHTTP3Defaults() {
	if cfg.Server.HTTP3.Enabled == nil {
		enabled := true
		cfg.Server.HTTP3.Enabled = &enabled
	}
	cfg.Server.HTTP3.CongestionControl = strings.TrimSpace(cfg.Server.HTTP3.CongestionControl)
	if cfg.Server.HTTP3.CongestionControl == "" {
		cfg.Server.HTTP3.CongestionControl = "bbr"
	}
	cfg.Server.HTTP3.BBRProfile = strings.TrimSpace(cfg.Server.HTTP3.BBRProfile)
	if cfg.Server.HTTP3.BBRProfile == "" {
		cfg.Server.HTTP3.BBRProfile = "high-loss"
	}
	if cfg.Server.HTTP3.InitialPacketSize == 0 {
		cfg.Server.HTTP3.InitialPacketSize = 1440
	}
	if cfg.Server.HTTP3.DisablePMTUD == nil {
		disable := true
		cfg.Server.HTTP3.DisablePMTUD = &disable
	}
	if cfg.Server.HTTP3.UDPIdleTimeout <= 0 {
		cfg.Server.HTTP3.UDPIdleTimeout = 120
	}
	if cfg.Server.HTTP3.MaxIncomingStreams <= 0 {
		cfg.Server.HTTP3.MaxIncomingStreams = 1024
	}
	if cfg.Server.HTTP3.EnableTCPConnect == nil {
		enableTCP := true
		cfg.Server.HTTP3.EnableTCPConnect = &enableTCP
	}
}

// applyOutboundDefaults initializes optional outbound settings.
func (cfg *Config) applyOutboundDefaults() {
	// Reserved for future outbound defaults.
}

// GetAdminCertificates returns certificate paths for admin panel
func (cfg *Config) GetAdminCertificates() (certPath, keyPath, caPath string) {
	// If admin panel doesn't have its own certificate configuration, use the server's
	if cfg.Admin.Certificates == nil || cfg.Admin.Certificates.CertPath == "" {
		return cfg.Server.Certificates.CertPath, cfg.Server.Certificates.KeyPath, cfg.Server.Certificates.CAPath
	}
	return cfg.Admin.Certificates.CertPath, cfg.Admin.Certificates.KeyPath, cfg.Admin.Certificates.CAPath
}

// SaveConfig saves the configuration to a file
func (cfg *Config) SaveConfig(path string) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to encode config: %v", err)
	}

	if err := os.WriteFile(path, data, 0644); err != nil {
		return fmt.Errorf("failed to write config file: %v", err)
	}

	log.Printf("Configuration saved to %s", path)
	return nil
}

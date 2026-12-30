package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/wailsapp/wails/v3/pkg/application"
	"golang.org/x/sys/windows"

	"github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/internal/diag"
	"github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/internal/geoip"
	"github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/internal/iphlp"
	"github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/internal/latency"
	"github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/internal/router"
	"github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/internal/speedtest"
	"github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/internal/tunnel"
)

// Status is emitted by the "status" event and returned by GetStatus.
type Status struct {
	Connected bool          `json:"connected"`
	Admin     bool          `json:"admin"`
	Interface string        `json:"interface"`
	TunnelIP  string        `json:"tunnelIP"`
	Endpoints []string      `json:"endpoints"`
	Profile   string        `json:"profile"`
	Policy    router.Policy `json:"policy"`
	Stats     router.Stats  `json:"stats"`
	Uptime    int64         `json:"uptime"`
	LastError string        `json:"lastError"`

	InterfaceIndex        uint32            `json:"interfaceIndex"`
	InterfaceMetric       uint32            `json:"interfaceMetric"`
	PhysicalName          string            `json:"physicalName"`
	PhysicalIP            string            `json:"physicalIP"`
	PhysicalGateway       string            `json:"physicalGateway"`
	PhysicalMetric        uint32            `json:"physicalMetric"`
	DefaultRouteOK        bool              `json:"defaultRouteOK"`
	DefaultRouteEffective uint32            `json:"defaultRouteEffective"`
	HandshakeSec          int64             `json:"handshakeSec"`
	HandshakeAge          int64             `json:"handshakeAge"`
	LatencyMs             int               `json:"latencyMs"`
	RxBytes               uint64            `json:"rxBytes"`
	TxBytes               uint64            `json:"txBytes"`
	Decisions             []router.Decision `json:"decisions"`
}

// LogEntry is a timestamped log line.
type LogEntry struct {
	Time    string `json:"time"`
	Level   string `json:"level"`
	Message string `json:"message"`
}

// ProfileInfo describes a saved configuration.
type ProfileInfo struct {
	Name     string `json:"name"`
	Endpoint string `json:"endpoint"`
	Address  string `json:"address"`
	Modified string `json:"modified"`
}

// ProcessInfo describes an executable available for process split rules.
type ProcessInfo struct {
	Name        string `json:"name"`
	Path        string `json:"path"`
	PID         uint32 `json:"pid"`
	MemoryBytes uint64 `json:"memoryBytes"` // summed working set of this executable's processes
}

// ProfileTestResult reports endpoint latency and, when the profile is the
// active connected tunnel, measured download throughput.
type ProfileTestResult struct {
	LatencyMs    int     `json:"latencyMs"`
	DownloadMbps float64 `json:"downloadMbps"`
	SpeedTested  bool    `json:"speedTested"`
	Error        string  `json:"error"`
	TestedAt     int64   `json:"testedAt"`
}

// PresetInfo describes a routing preset.
type PresetInfo struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

type settings struct {
	Profile            string                       `json:"profile"`
	Policy             router.Policy                `json:"policy"`
	TestResults        map[string]ProfileTestResult `json:"testResults,omitempty"`
	TestResultsVersion int                          `json:"testResultsVersion,omitempty"`
}

// testResultsVersion invalidates cached measurements produced by older, less
// accurate probes (for example the TCP fallback that returned local proxy RTTs).
const testResultsVersion = 2

// AppService is the Wails v3 bound service exposed to the frontend.
type AppService struct {
	mu        sync.Mutex
	app       *application.App
	win       application.Window
	session   *tunnel.Session
	cfg       *tunnel.Config
	settings  settings
	logs      []LogEntry
	started   time.Time
	lastError string
	latStop   chan struct{}
	latencyMs atomic.Int64
	admin     bool
	endpoints []string
}

var presets = []PresetInfo{
	{"global", "全局代理", "所有非局域网流量走 VPN"},
	{"direct", "全局直连", "所有流量直连（仅保留隧道）"},
	{"cn-direct", "国内直连 / 国外代理", "中国大陆等地区直连，其他地区走 VPN"},
	{"cn-only", "仅国内走 VPN", "仅中国大陆等地区走 VPN"},
	{"process-include", "仅指定进程走 VPN", "只有进程白名单中的程序走 VPN"},
	{"process-exclude", "指定进程直连", "进程黑名单中的程序直连，其余走 VPN"},
}

func configDirOrTemp() string {
	dir, err := configDir()
	if err != nil {
		return os.TempDir()
	}
	return dir
}

func configDir() (string, error) {
	if override := strings.TrimSpace(os.Getenv("AMNEZIAWG_SPLIT_CONFIG_DIR")); override != "" {
		if err := os.MkdirAll(filepath.Join(override, "profiles"), 0700); err != nil {
			return "", err
		}
		return override, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, "AmneziaWGSplit")
	if err := os.MkdirAll(filepath.Join(dir, "profiles"), 0700); err != nil {
		return "", err
	}
	return dir, nil
}

func newAppService(app *application.App) *AppService {
	s := &AppService{
		app:      app,
		settings: settings{Policy: router.DefaultPolicy()},
	}
	dir, err := configDir()
	if err == nil {
		if b, err := os.ReadFile(filepath.Join(dir, "settings.json")); err == nil {
			_ = json.Unmarshal(b, &s.settings)
		}
	}
	if s.settings.Profile != "" {
		if cfg, err := s.loadProfile(s.settings.Profile); err == nil {
			s.cfg = cfg
		}
	}
	if !validPolicy(s.settings.Policy) {
		s.settings.Policy = router.DefaultPolicy()
	}
	if s.settings.Policy.ProcessRules == nil {
		s.settings.Policy.ProcessRules = []string{}
	}
	if s.settings.Policy.CountryRules == nil {
		s.settings.Policy.CountryRules = []string{}
	}
	if s.settings.TestResults == nil {
		s.settings.TestResults = map[string]ProfileTestResult{}
	}
	if s.settings.TestResultsVersion != testResultsVersion {
		s.settings.TestResults = map[string]ProfileTestResult{}
		s.settings.TestResultsVersion = testResultsVersion
		_ = s.saveSettings()
	}
	s.admin = s.IsAdmin()
	s.log("info", "AmneziaWG Split 服务已启动")
	return s
}

func (s *AppService) log(level, msg string) {
	e := LogEntry{
		Time:    time.Now().Format("15:04:05"),
		Level:   level,
		Message: msg,
	}
	diag.Trace(level, msg)
	s.mu.Lock()
	s.logs = append(s.logs, e)
	if len(s.logs) > 300 {
		s.logs = s.logs[len(s.logs)-300:]
	}
	s.mu.Unlock()
	if s.app != nil {
		s.app.Event.Emit("log", e)
	}
}

func (s *AppService) emitStatus() {
	if s.app == nil {
		return
	}
	s.app.Event.Emit("status", s.Status())
}

// startLatencyMonitor periodically measures RTT to the active peer endpoint.
// It also resolves and caches the endpoint list for Status, so status ticks
// never perform DNS lookups.
func (s *AppService) startLatencyMonitor(cfg *tunnel.Config) {
	var ip netip.Addr
	var port uint16
	var endpoints []string
	if cfg != nil {
		eps, ips, err := cfg.ResolveEndpoints()
		if err == nil {
			endpoints = eps
			if len(ips) > 0 {
				ip = ips[0]
				if len(eps) > 0 {
					if host, ps, e := net.SplitHostPort(eps[0]); e == nil && host != "" {
						if v, e2 := strconv.Atoi(ps); e2 == nil && v > 0 && v < 65536 {
							port = uint16(v)
						}
					}
				}
			}
		}
	}
	s.mu.Lock()
	if s.latStop != nil {
		close(s.latStop)
		s.latStop = nil
	}
	s.latencyMs.Store(-1)
	s.endpoints = endpoints
	stop := make(chan struct{})
	s.latStop = stop
	s.mu.Unlock()
	if !ip.IsValid() {
		return
	}
	go func() {
		defer diag.Guard("latency")
		for {
			ms := latency.Measure(ip, port)
			s.latencyMs.Store(int64(ms))
			select {
			case <-stop:
				return
			case <-time.After(4 * time.Second):
			}
		}
	}()
}

func (s *AppService) stopLatencyMonitor() {
	s.mu.Lock()
	if s.latStop != nil {
		close(s.latStop)
		s.latStop = nil
	}
	s.mu.Unlock()
	s.latencyMs.Store(-1)
}

// validPolicy reports whether p looks like a policy written by this app rather
// than a zero-initialized struct from a corrupted or partial settings file.
func validPolicy(p router.Policy) bool {
	if p.ProcessMode != router.ModeOff && p.ProcessMode != router.ModeInclude && p.ProcessMode != router.ModeExclude {
		return false
	}
	if p.CountryMode != router.ModeOff && p.CountryMode != router.ModeInclude && p.CountryMode != router.ModeExclude {
		return false
	}
	// DefaultPolicy (global) has DefaultVPN=true; a completely zero policy is
	// never produced by the UI, so treat it as invalid.
	if !p.DefaultVPN && p.ProcessMode == router.ModeOff && p.CountryMode == router.ModeOff && !p.ProcessFirst && !p.BypassLAN {
		return false
	}
	return true
}

// saveSettings atomically persists a snapshot of settings (profile, routing
// policy and cached profile test results) to settings.json.
func (s *AppService) saveSettings() error {
	s.mu.Lock()
	snap := s.settings
	snap.TestResults = make(map[string]ProfileTestResult, len(s.settings.TestResults))
	for k, v := range s.settings.TestResults {
		snap.TestResults[k] = v
	}
	if snap.Policy.ProcessRules != nil {
		snap.Policy.ProcessRules = append([]string(nil), snap.Policy.ProcessRules...)
	}
	if snap.Policy.CountryRules != nil {
		snap.Policy.CountryRules = append([]string(nil), snap.Policy.CountryRules...)
	}
	s.mu.Unlock()
	dir, err := configDir()
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "settings.json")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (s *AppService) profilePath(name string) (string, error) {
	if name == "" || strings.ContainsAny(name, `\/:`) || name == "." || name == ".." {
		return "", fmt.Errorf("无效的配置名称")
	}
	dir, err := configDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "profiles", name+".conf"), nil
}

func (s *AppService) loadProfile(name string) (*tunnel.Config, error) {
	p, err := s.profilePath(name)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	return tunnel.ParseConfig(string(b))
}

// IsAdmin reports whether the current process has Administrator privileges.
func (s *AppService) IsAdmin() bool {
	// Token(0) is an invalid handle; GetCurrentProcessToken returns the
	// current process pseudo token (-4) accepted by GetTokenInformation.
	token := windows.GetCurrentProcessToken()
	if token.IsElevated() {
		return true
	}
	groups, err := token.GetTokenGroups()
	if err != nil {
		return false
	}
	admin, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return false
	}
	adminStr := admin.String()
	for _, g := range groups.AllGroups() {
		if g.Attributes&windows.SE_GROUP_ENABLED != 0 && g.Sid.String() == adminStr {
			return true
		}
	}
	return false
}

// WindowMinimize minimizes the frameless main window.
func (s *AppService) WindowMinimize() {
	if s.win != nil {
		s.win.Minimise()
	}
}

// WindowToggleMaximize toggles maximized state of the frameless main window.
func (s *AppService) WindowToggleMaximize() {
	if s.win != nil {
		s.win.ToggleMaximise()
	}
}

// WindowIsMaximized reports whether the main window is maximized.
func (s *AppService) WindowIsMaximized() bool {
	if s.win == nil {
		return false
	}
	return s.win.IsMaximised()
}

// WindowClose closes the main window (and stops the tunnel via the closing hook).
func (s *AppService) WindowClose() {
	if s.win != nil {
		s.win.Close()
	}
}

// RestartAsAdmin relaunches the application with a UAC elevation prompt.
func (s *AppService) RestartAsAdmin() error {
	if s.IsAdmin() {
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	verb, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	file, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	if err := windows.ShellExecute(0, verb, file, nil, nil, windows.SW_SHOWNORMAL); err != nil {
		return fmt.Errorf("提权启动失败: %w", err)
	}
	if s.app != nil {
		go func() {
			time.Sleep(300 * time.Millisecond)
			s.app.Quit()
		}()
	}
	return nil
}

// Status returns the current connection state, policy and counters. It reads
// cached admin/endpoint state and queries the session outside s.mu, so a
// status tick never blocks service operations.
func (s *AppService) Status() Status {
	s.mu.Lock()
	sess := s.session
	cfg := s.cfg
	started := s.started
	endpoints := append([]string(nil), s.endpoints...)
	st := Status{
		Admin:     s.admin,
		Profile:   s.settings.Profile,
		Policy:    s.settings.Policy,
		LastError: s.lastError,
		LatencyMs: -1,
	}
	s.mu.Unlock()
	if sess != nil && cfg != nil {
		st.Connected = true
		st.Interface = sess.Name
		st.TunnelIP = cfg.TunnelIPv4().String()
		st.Stats = sess.Stats()
		st.Uptime = int64(time.Since(started).Seconds())
		st.Endpoints = endpoints
		link := sess.Router.LinkInfo()
		st.InterfaceIndex = link.InterfaceIndex
		st.InterfaceMetric = link.InterfaceMetric
		st.PhysicalName = link.PhysicalName
		st.PhysicalIP = link.PhysicalIP
		st.PhysicalGateway = link.PhysicalGateway
		st.PhysicalMetric = link.PhysicalMetric
		st.DefaultRouteOK = link.DefaultRouteOK
		st.DefaultRouteEffective = link.DefaultRouteEffective
		hs, rx, tx := sess.TunnelStats()
		st.HandshakeSec = hs
		st.RxBytes = rx
		st.TxBytes = tx
		if hs > 0 {
			st.HandshakeAge = time.Now().Unix() - hs
		} else {
			st.HandshakeAge = -1
		}
		st.Decisions = sess.Router.RecentDecisions()
		st.LatencyMs = int(s.latencyMs.Load())
	}
	return st
}

// GetCountries returns the embedded GeoIP country list.
func (s *AppService) GetCountries() []geoip.Country {
	return geoip.Countries()
}

// GetPresetPolicies returns each preset ID mapped to its policy (no side effects).
func (s *AppService) GetPresetPolicies() map[string]router.Policy {
	out := make(map[string]router.Policy, len(presets))
	for _, p := range presets {
		out[p.ID] = router.Preset(p.ID)
	}
	return out
}

// ClearLogs clears the in-memory log buffer.
func (s *AppService) ClearLogs() {
	s.mu.Lock()
	s.logs = nil
	s.mu.Unlock()
}

// GetPresets returns available routing presets.
func (s *AppService) GetPresets() []PresetInfo {
	return presets
}

// GetLogs returns recent log lines.
func (s *AppService) GetLogs() []LogEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]LogEntry, len(s.logs))
	copy(out, s.logs)
	return out
}

// ListProfiles returns saved .conf profiles.
func (s *AppService) ListProfiles() []ProfileInfo {
	dir, err := configDir()
	if err != nil {
		return nil
	}
	entries, err := os.ReadDir(filepath.Join(dir, "profiles"))
	if err != nil {
		return nil
	}
	var out []ProfileInfo
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
			continue
		}
		name := strings.TrimSuffix(e.Name(), ".conf")
		cfg, err := s.loadProfile(name)
		if err != nil {
			continue
		}
		ep := ""
		if len(cfg.Peers) > 0 {
			ep = cfg.Peers[0].Endpoint
		}
		addr := ""
		if len(cfg.Interface.Address) > 0 {
			addr = cfg.Interface.Address[0].String()
		}
		mod := ""
		if info, err := e.Info(); err == nil {
			mod = info.ModTime().Format("2006-01-02 15:04")
		}
		out = append(out, ProfileInfo{Name: name, Endpoint: ep, Address: addr, Modified: mod})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func sanitizeProfileName(name string) string {
	name = strings.TrimSpace(name)
	name = strings.TrimSuffix(name, ".conf")
	var b strings.Builder
	for _, r := range name {
		if r == '/' || r == '\\' || r == ':' || r == '.' || r == '*' || r == '?' || r == '"' || r == '<' || r == '>' || r == '|' {
			b.WriteByte('_')
			continue
		}
		if r < 32 {
			continue
		}
		b.WriteRune(r)
	}
	out := strings.Trim(b.String(), " _")
	if len(out) > 80 {
		out = out[:80]
	}
	if out == "" || out == ".." {
		return "profile"
	}
	return out
}

// activateProfile switches the active configuration. If the tunnel is running,
// it is restarted with the new configuration using the current policy.
func (s *AppService) activateProfile(name string, cfg *tunnel.Config) (err error) {
	defer func() {
		if r := recover(); r != nil {
			diag.Crash("activateProfile", r, debug.Stack())
			err = fmt.Errorf("切换配置时发生内部异常: %v", r)
			s.setLastError(err.Error())
			s.emitStatus()
		}
	}()
	s.mu.Lock()
	oldCfg, oldName := s.cfg, s.settings.Profile
	sess := s.session
	pol := s.settings.Policy
	s.mu.Unlock()

	if sess != nil {
		s.stopLatencyMonitor()
		sess.Stop()
		s.mu.Lock()
		s.session = nil
		s.cfg = cfg
		s.settings.Profile = name
		s.mu.Unlock()
		s.log("info", "正在切换到新配置并重连隧道: "+name+" ...")
		s.setLastError("")
		newSess, err := tunnel.Start(cfg, pol, func(level, msg string) {
			s.log(level, msg)
		})
		if err != nil {
			s.mu.Lock()
			s.cfg = oldCfg
			s.settings.Profile = oldName
			s.lastError = "切换配置失败: " + err.Error()
			s.mu.Unlock()
			_ = s.saveSettings()
			s.log("error", "切换配置失败: "+err.Error())
			s.emitStatus()
			return fmt.Errorf("切换配置失败: %w", err)
		}
		s.mu.Lock()
		s.session = newSess
		s.started = time.Now()
		s.lastError = ""
		s.mu.Unlock()
		s.startLatencyMonitor(cfg)
		s.log("info", "已切换到配置: "+name+"（隧道已重连）")
	} else {
		s.mu.Lock()
		s.cfg = cfg
		s.settings.Profile = name
		s.mu.Unlock()
		s.log("info", "已选择配置: "+name)
	}
	_ = s.saveSettings()
	s.emitStatus()
	return nil
}

// ImportConfig validates and saves an AmneziaWG .conf profile.
func (s *AppService) ImportConfig(name, content string) error {
	cfg, err := tunnel.ParseConfig(content)
	if err != nil {
		return fmt.Errorf("配置校验失败: %w", err)
	}
	name = sanitizeProfileName(name)
	p, err := s.profilePath(name)
	if err != nil {
		return err
	}
	if err := os.WriteFile(p, []byte(content), 0600); err != nil {
		return err
	}
	s.dropTestResult(name)
	_ = s.saveSettings()
	return s.activateProfile(name, cfg)
}

// ErrProfileExists is returned when an imported configuration duplicates an
// already saved profile, either by name or by content.
var ErrProfileExists = errors.New("配置已存在")

// normalizedConf canonicalizes line endings and surrounding whitespace so two
// .conf files that differ only in CRLF/LF are treated as the same content.
func normalizedConf(content string) string {
	content = strings.ReplaceAll(content, "\r\n", "\n")
	content = strings.ReplaceAll(content, "\r", "\n")
	return strings.TrimSpace(content)
}

// profileExists reports whether a saved profile with this name exists.
func (s *AppService) profileExists(name string) bool {
	p, err := s.profilePath(name)
	if err != nil {
		return false
	}
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

// findDuplicateProfile returns the name of a saved profile whose content equals
// content, or "" when none matches.
func (s *AppService) findDuplicateProfile(content string) string {
	target := normalizedConf(content)
	dir, err := configDir()
	if err != nil {
		return ""
	}
	profilesDir := filepath.Join(dir, "profiles")
	entries, err := os.ReadDir(profilesDir)
	if err != nil {
		return ""
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(profilesDir, e.Name()))
		if err != nil {
			continue
		}
		if normalizedConf(string(b)) == target {
			return strings.TrimSuffix(e.Name(), ".conf")
		}
	}
	return ""
}

// ImportConfigFromFile reads a .conf file from disk, validates and imports it.
// It returns ErrProfileExists (with the conflicting profile name) when a saved
// profile already has the same name or the same content.
func (s *AppService) ImportConfigFromFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	cfg, err := tunnel.ParseConfig(string(b))
	if err != nil {
		return "", fmt.Errorf("配置校验失败: %w", err)
	}
	name := sanitizeProfileName(filepath.Base(path))
	if s.profileExists(name) {
		return name, ErrProfileExists
	}
	if dup := s.findDuplicateProfile(string(b)); dup != "" {
		return dup, ErrProfileExists
	}
	p, err := s.profilePath(name)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(p, b, 0600); err != nil {
		return "", err
	}
	s.dropTestResult(name)
	_ = s.saveSettings()
	if err := s.activateProfile(name, cfg); err != nil {
		return "", err
	}
	return name, nil
}

// ExportConfigFile writes a saved profile to the specified path.
func (s *AppService) ExportConfigFile(name, path string) error {
	p, err := s.profilePath(name)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0600)
}

// ExportAllConfigs writes every saved profile into dir as <name>.conf and
// returns the names that were exported.
func (s *AppService) ExportAllConfigs(dir string) ([]string, error) {
	profiles := s.ListProfiles()
	exported := make([]string, 0, len(profiles))
	for _, p := range profiles {
		dst := filepath.Join(dir, p.Name+".conf")
		if err := s.ExportConfigFile(p.Name, dst); err != nil {
			return exported, fmt.Errorf("导出 %s 失败: %w", p.Name, err)
		}
		exported = append(exported, p.Name)
	}
	return exported, nil
}

// DeleteProfile removes a saved profile.
func (s *AppService) DeleteProfile(name string) error {
	s.mu.Lock()
	active := s.settings.Profile == name
	connected := s.session != nil
	s.mu.Unlock()
	if active && connected {
		return fmt.Errorf("请先断开连接再删除当前配置")
	}
	p, err := s.profilePath(name)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil {
		return err
	}
	s.dropTestResult(name)
	if active {
		s.mu.Lock()
		s.settings.Profile = ""
		s.cfg = nil
		s.mu.Unlock()
	}
	_ = s.saveSettings()
	s.log("info", "已删除配置: "+name)
	s.emitStatus()
	return nil
}

// RenameProfile renames a saved configuration.
func (s *AppService) RenameProfile(oldName, newName string) error {
	newName = sanitizeProfileName(newName)
	if newName == oldName {
		return nil
	}
	oldPath, err := s.profilePath(oldName)
	if err != nil {
		return err
	}
	newPath, err := s.profilePath(newName)
	if err != nil {
		return err
	}
	if _, err := os.Stat(newPath); err == nil {
		return fmt.Errorf("配置 %s 已存在", newName)
	}
	if err := os.Rename(oldPath, newPath); err != nil {
		return err
	}
	s.mu.Lock()
	active := s.settings.Profile == oldName
	if active {
		s.settings.Profile = newName
	}
	if res, ok := s.settings.TestResults[oldName]; ok {
		delete(s.settings.TestResults, oldName)
		s.settings.TestResults[newName] = res
	}
	s.mu.Unlock()
	_ = s.saveSettings()
	s.log("info", "已重命名配置: "+oldName+" -> "+newName)
	s.emitStatus()
	return nil
}

// DuplicateProfile copies a saved configuration under a new name.
func (s *AppService) DuplicateProfile(srcName, dstName string) error {
	dstName = sanitizeProfileName(dstName)
	if dstName == srcName {
		return fmt.Errorf("新名称不能与原名称相同")
	}
	srcPath, err := s.profilePath(srcName)
	if err != nil {
		return err
	}
	dstPath, err := s.profilePath(dstName)
	if err != nil {
		return err
	}
	if _, err := os.Stat(dstPath); err == nil {
		return fmt.Errorf("配置 %s 已存在", dstName)
	}
	b, err := os.ReadFile(srcPath)
	if err != nil {
		return err
	}
	if _, err := tunnel.ParseConfig(string(b)); err != nil {
		return fmt.Errorf("配置校验失败: %w", err)
	}
	if err := os.WriteFile(dstPath, b, 0600); err != nil {
		return err
	}
	s.dropTestResult(dstName)
	_ = s.saveSettings()
	s.log("info", "已复制配置: "+srcName+" -> "+dstName)
	s.emitStatus()
	return nil
}

// SelectProfile chooses a saved profile as active (reconnects if connected).
func (s *AppService) SelectProfile(name string) error {
	cfg, err := s.loadProfile(name)
	if err != nil {
		return fmt.Errorf("读取配置失败: %w", err)
	}
	return s.activateProfile(name, cfg)
}

// GetProfileContent returns the raw content of a saved profile.
func (s *AppService) GetProfileContent(name string) (string, error) {
	p, err := s.profilePath(name)
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(p)
	return string(b), err
}

// ApplyPreset applies a named routing preset and persists it.
func (s *AppService) ApplyPreset(name string) (router.Policy, error) {
	found := false
	for _, p := range presets {
		if p.ID == name {
			found = true
			break
		}
	}
	if !found {
		return router.Policy{}, fmt.Errorf("未知预设: %s", name)
	}
	pol := router.Preset(name)
	s.mu.Lock()
	s.settings.Policy = pol
	sess := s.session
	s.mu.Unlock()
	if sess != nil {
		sess.SetPolicy(pol)
	}
	_ = s.saveSettings()
	s.log("info", "已应用分流预设: "+name)
	s.emitStatus()
	return pol, nil
}

// SavePolicy applies and persists a custom routing policy.
func (s *AppService) SavePolicy(p router.Policy) error {
	if p.ProcessRules == nil {
		p.ProcessRules = []string{}
	}
	if p.CountryRules == nil {
		p.CountryRules = []string{}
	}
	if p.ProcessMode != router.ModeOff && p.ProcessMode != router.ModeInclude && p.ProcessMode != router.ModeExclude {
		return fmt.Errorf("invalid process mode")
	}
	if p.CountryMode != router.ModeOff && p.CountryMode != router.ModeInclude && p.CountryMode != router.ModeExclude {
		return fmt.Errorf("invalid country mode")
	}
	s.mu.Lock()
	s.settings.Policy = p
	sess := s.session
	s.mu.Unlock()
	if sess != nil {
		sess.SetPolicy(p)
	}
	_ = s.saveSettings()
	s.emitStatus()
	return nil
}

// Connect starts the tunnel with the active profile and policy.
func (s *AppService) Connect() (err error) {
	defer func() {
		if r := recover(); r != nil {
			diag.Crash("Connect", r, debug.Stack())
			err = fmt.Errorf("启动隧道时发生内部异常: %v（详见 %s\\crash.log）", r, configDirOrTemp())
			s.setLastError(err.Error())
			s.emitStatus()
		}
	}()
	s.mu.Lock()
	if s.session != nil {
		s.mu.Unlock()
		return fmt.Errorf("隧道已连接")
	}
	cfg := s.cfg
	pol := s.settings.Policy
	profName := s.settings.Profile
	s.lastError = ""
	s.mu.Unlock()
	s.emitStatus()
	if cfg == nil {
		return fmt.Errorf("请先导入或选择配置文件")
	}
	if !s.IsAdmin() {
		errMsg := "需要管理员权限：请以管理员身份运行本程序（或点击左下角「以管理员身份重启」）"
		s.setLastError(errMsg)
		s.log("error", errMsg)
		return fmt.Errorf("%s", errMsg)
	}
	s.log("info", "正在启动隧道（配置："+profName+"）...")
	sess, err := tunnel.Start(cfg, pol, func(level, msg string) {
		s.log(level, msg)
	})
	if err != nil {
		s.setLastError(err.Error())
		s.log("error", "启动隧道失败: "+err.Error())
		s.emitStatus()
		return err
	}
	s.mu.Lock()
	s.session = sess
	s.started = time.Now()
	s.lastError = ""
	s.mu.Unlock()
	s.startLatencyMonitor(cfg)
	s.emitStatus()
	return nil
}

func (s *AppService) setLastError(msg string) {
	s.mu.Lock()
	s.lastError = msg
	s.mu.Unlock()
}

// Disconnect stops the tunnel and removes routes.
func (s *AppService) Disconnect() error {
	defer diag.Guard("Disconnect")
	s.mu.Lock()
	sess := s.session
	s.session = nil
	s.endpoints = nil
	s.mu.Unlock()
	if sess != nil {
		s.stopLatencyMonitor()
		s.log("info", "正在断开隧道并清理路由...")
		sess.Stop()
		s.log("info", "隧道已断开，路由已还原")
	}
	s.emitStatus()
	return nil
}

// GetProcesses enumerates running processes with their executable paths.
func (s *AppService) GetProcesses() []ProcessInfo {
	defer diag.Guard("GetProcesses")
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return nil
	}
	seen := map[string]int{}
	var out []ProcessInfo
	for {
		pid := pe.ProcessID
		if pid > 4 {
			path := iphlp.ProcessPath(pid)
			if path != "" {
				lower := strings.ToLower(path)
				mem := iphlp.ProcessMemory(pid)
				if idx, ok := seen[lower]; ok {
					out[idx].MemoryBytes += mem
				} else {
					name := windows.UTF16ToString(pe.ExeFile[:])
					if name == "" {
						name = filepath.Base(path)
					}
					seen[lower] = len(out)
					out = append(out, ProcessInfo{Name: name, Path: path, PID: pid, MemoryBytes: mem})
				}
			}
		}
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}

// GetTestResults returns cached endpoint latency/speed results per profile.
func (s *AppService) GetTestResults() map[string]ProfileTestResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]ProfileTestResult, len(s.settings.TestResults))
	for k, v := range s.settings.TestResults {
		out[k] = v
	}
	return out
}

func (s *AppService) storeTestResult(name string, res ProfileTestResult) {
	s.mu.Lock()
	if s.settings.TestResults == nil {
		s.settings.TestResults = map[string]ProfileTestResult{}
	}
	s.settings.TestResultsVersion = testResultsVersion
	res.TestedAt = time.Now().UnixMilli()
	s.settings.TestResults[name] = res
	s.mu.Unlock()
	_ = s.saveSettings()
}

func (s *AppService) dropTestResult(name string) {
	s.mu.Lock()
	delete(s.settings.TestResults, name)
	s.mu.Unlock()
}

// TestProfile measures endpoint latency for a saved profile. When the profile
// is the active connected tunnel it also measures download throughput.
func (s *AppService) TestProfile(name string) ProfileTestResult {
	res := ProfileTestResult{LatencyMs: -1}
	defer diag.Guard("TestProfile")
	defer func() { s.storeTestResult(name, res) }()
	cfg, err := s.loadProfile(name)
	if err != nil {
		res.Error = "读取配置失败: " + err.Error()
		return res
	}
	eps, ips, err := cfg.ResolveEndpoints()
	if err != nil || len(ips) == 0 {
		res.Error = "无法解析 Endpoint"
		return res
	}
	var port uint16
	if len(eps) > 0 {
		if _, ps, e := net.SplitHostPort(eps[0]); e == nil {
			if v, e2 := strconv.Atoi(ps); e2 == nil && v > 0 && v < 65536 {
				port = uint16(v)
			}
		}
	}
	res.LatencyMs = latency.Measure(ips[0], port)
	if res.LatencyMs < 0 {
		res.Error = "延迟超时"
	}
	s.mu.Lock()
	active := s.session != nil && s.settings.Profile == name
	s.mu.Unlock()
	if active {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		mbps, _, err := speedtest.DownloadDefault(ctx)
		cancel()
		if err == nil && mbps > 0 {
			res.DownloadMbps = math.Round(mbps*10) / 10
			res.SpeedTested = true
			if res.LatencyMs >= 0 {
				s.log("info", fmt.Sprintf("测速完成（%s）：延迟 %d ms，下行 %.1f Mbps", name, res.LatencyMs, res.DownloadMbps))
			} else {
				s.log("info", fmt.Sprintf("测速完成（%s）：下行 %.1f Mbps", name, res.DownloadMbps))
			}
		} else if err != nil {
			if res.Error == "" {
				res.Error = "测速失败: " + err.Error()
			}
		}
	}
	return res
}

// GeoIPLookup returns the country code and name for an IP (diagnostics).
func (s *AppService) GeoIPLookup(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return "ZZ"
	}
	code := geoip.Lookup(addr)
	for _, c := range geoip.Countries() {
		if c.Code == code {
			return code + " " + c.Name
		}
	}
	return code
}

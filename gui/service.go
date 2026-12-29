package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/wailsapp/wails/v3/pkg/application"
	"golang.org/x/sys/windows"

	"github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/internal/geoip"
	"github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/internal/iphlp"
	"github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/internal/router"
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
}

// ProcessInfo describes an executable available for process split rules.
type ProcessInfo struct {
	Name string `json:"name"`
	Path string `json:"path"`
	PID  uint32 `json:"pid"`
}

// PresetInfo describes a routing preset.
type PresetInfo struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

type settings struct {
	Profile string        `json:"profile"`
	Policy  router.Policy `json:"policy"`
}

// AppService is the Wails v3 bound service exposed to the frontend.
type AppService struct {
	mu       sync.Mutex
	app      *application.App
	session  *tunnel.Session
	cfg      *tunnel.Config
	settings settings
	logs     []LogEntry
	started  time.Time
}

var presets = []PresetInfo{
	{"global", "全局代理", "所有非局域网流量走 VPN"},
	{"direct", "全局直连", "所有流量直连（仅保留隧道）"},
	{"cn-direct", "国内直连 / 国外代理", "中国大陆等地区直连，其他地区走 VPN"},
	{"cn-only", "仅国内走 VPN", "仅中国大陆等地区走 VPN"},
	{"process-include", "仅指定进程走 VPN", "只有进程白名单中的程序走 VPN"},
	{"process-exclude", "指定进程直连", "进程黑名单中的程序直连，其余走 VPN"},
}

func configDir() (string, error) {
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
	if s.settings.Policy.ProcessRules == nil {
		s.settings.Policy.ProcessRules = []string{}
	}
	if s.settings.Policy.CountryRules == nil {
		s.settings.Policy.CountryRules = []string{}
	}
	s.log("info", "AmneziaWG Split 服务已启动")
	return s
}

func (s *AppService) log(level, msg string) {
	e := LogEntry{
		Time:    time.Now().Format("15:04:05"),
		Level:   level,
		Message: msg,
	}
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

func (s *AppService) saveSettings() error {
	dir, err := configDir()
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(s.settings, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "settings.json"), b, 0600)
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
	token := windows.Token(0)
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

// Status returns the current connection state, policy and counters.
func (s *AppService) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Status{
		Admin:   s.IsAdmin(),
		Profile: s.settings.Profile,
		Policy:  s.settings.Policy,
	}
	if s.session != nil && s.cfg != nil {
		st.Connected = true
		st.Interface = s.session.Name
		st.TunnelIP = s.cfg.TunnelIPv4().String()
		st.Stats = s.session.Stats()
		st.Uptime = int64(time.Since(s.started).Seconds())
		_, ips, _ := s.cfg.ResolveEndpoints()
		for _, ip := range ips {
			st.Endpoints = append(st.Endpoints, ip.String())
		}
	}
	return st
}

// GetCountries returns the embedded GeoIP country list.
func (s *AppService) GetCountries() []geoip.Country {
	return geoip.Countries()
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
		out = append(out, ProfileInfo{Name: name, Endpoint: ep, Address: addr})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// ImportConfig validates and saves an AmneziaWG .conf profile.
func (s *AppService) ImportConfig(name, content string) error {
	cfg, err := tunnel.ParseConfig(content)
	if err != nil {
		return fmt.Errorf("配置校验失败: %w", err)
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = "profile"
	}
	p, err := s.profilePath(name)
	if err != nil {
		return err
	}
	if err := os.WriteFile(p, []byte(content), 0600); err != nil {
		return err
	}
	s.mu.Lock()
	s.cfg = cfg
	s.settings.Profile = name
	s.mu.Unlock()
	_ = s.saveSettings()
	s.log("info", "已导入配置: "+name)
	s.emitStatus()
	return nil
}

// DeleteProfile removes a saved profile.
func (s *AppService) DeleteProfile(name string) error {
	if s.settings.Profile == name && s.session != nil {
		return fmt.Errorf("请先断开连接再删除当前配置")
	}
	p, err := s.profilePath(name)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil {
		return err
	}
	if s.settings.Profile == name {
		s.mu.Lock()
		s.settings.Profile = ""
		s.cfg = nil
		s.mu.Unlock()
		_ = s.saveSettings()
	}
	s.emitStatus()
	return nil
}

// SelectProfile chooses a saved profile as active.
func (s *AppService) SelectProfile(name string) error {
	cfg, err := s.loadProfile(name)
	if err != nil {
		return fmt.Errorf("读取配置失败: %w", err)
	}
	s.mu.Lock()
	if s.session != nil {
		s.mu.Unlock()
		return fmt.Errorf("请先断开当前连接")
	}
	s.cfg = cfg
	s.settings.Profile = name
	s.mu.Unlock()
	_ = s.saveSettings()
	s.emitStatus()
	return nil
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
func (s *AppService) Connect() error {
	s.mu.Lock()
	if s.session != nil {
		s.mu.Unlock()
		return fmt.Errorf("隧道已连接")
	}
	cfg := s.cfg
	pol := s.settings.Policy
	s.mu.Unlock()
	if cfg == nil {
		return fmt.Errorf("请先导入或选择配置文件")
	}
	if !s.IsAdmin() {
		return fmt.Errorf("需要管理员权限：请以管理员身份运行本程序")
	}
	s.log("info", "正在启动隧道 "+s.settings.Profile+" ...")
	sess, err := tunnel.Start(cfg, pol, func(level, msg string) {
		s.log(level, msg)
	})
	if err != nil {
		s.log("error", err.Error())
		return err
	}
	s.mu.Lock()
	s.session = sess
	s.started = time.Now()
	s.mu.Unlock()
	s.emitStatus()
	return nil
}

// Disconnect stops the tunnel and removes routes.
func (s *AppService) Disconnect() error {
	s.mu.Lock()
	sess := s.session
	s.session = nil
	s.mu.Unlock()
	if sess != nil {
		sess.Stop()
		s.log("info", "隧道已断开，路由已还原")
	}
	s.emitStatus()
	return nil
}

// GetProcesses enumerates running processes with their executable paths.
func (s *AppService) GetProcesses() []ProcessInfo {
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
	seen := map[string]bool{}
	var out []ProcessInfo
	for {
		pid := pe.ProcessID
		if pid > 4 {
			path := iphlp.ProcessPath(pid)
			if path != "" {
				lower := strings.ToLower(path)
				if !seen[lower] {
					seen[lower] = true
					name := windows.UTF16ToString(pe.ExeFile[:])
					if name == "" {
						name = filepath.Base(path)
					}
					out = append(out, ProcessInfo{Name: name, Path: path, PID: pid})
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

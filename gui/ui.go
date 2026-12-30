package main

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
	"github.com/wailsapp/wails/v3/pkg/fluidui"
	"github.com/wailsapp/wails/v3/pkg/fluidui/lucide"
	"github.com/wailsapp/wails/v3/pkg/fluidui/skins"
	"github.com/wailsapp/wails/v3/pkg/fluidui/window"

	"github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/internal/geoip"
	"github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/internal/router"
)

// uiState holds the FluidUI state and binds it to AppService. Properties are
// safe from any goroutine; UI.Enqueue/Post reach the UI thread for toasts.
type uiState struct {
	svc *AppService
	app *application.App

	uiMu sync.Mutex
	ui   *fluidui.UI

	status       *fluidui.Property[Status]
	policy       *fluidui.Property[router.Policy]
	profileSel   *fluidui.Property[string]
	rateRx       *fluidui.Property[string]
	rateTx       *fluidui.Property[string]
	logs         *fluidui.Property[[]LogEntry]
	profiles     *fluidui.Property[[]ProfileInfo]
	profilesView *fluidui.Property[[]ProfileInfo]
	countries    *fluidui.Property[[]geoip.Country]
	processes    *fluidui.Property[[]ProcessInfo]
	testRes      *fluidui.Property[map[string]ProfileTestResult]
	testing      *fluidui.Property[map[string]bool]

	procQuery      *fluidui.Property[string]
	countryQuery   *fluidui.Property[string]
	ipQuery        *fluidui.Property[string]
	ipResult       *fluidui.Property[string]
	editName       *fluidui.Property[string]
	editText       *fluidui.Property[string]
	editingProfile *fluidui.Property[string]
	renaming       *fluidui.Property[string]
	renameValue    *fluidui.Property[string]
	sortKey        *fluidui.Property[string]
	sortAsc        *fluidui.Property[bool]
	manualProc     *fluidui.Property[string]

	presets        []PresetInfo
	presetPolicies map[string]router.Policy

	nav     *fluidui.Nav
	toaster *fluidui.Toaster

	rateMu        sync.Mutex
	prevConnected bool
	prevRx        uint64
	prevTx        uint64
	prevAt        time.Time

	policyMu         sync.Mutex
	lastServerPolicy router.Policy

	// chipIDs / procChipIDs are the chips currently mounted under
	// "country-chips" / "process-chips"; touched on the UI thread only.
	// shownCountryRules / shownProcessRules hold the rules they render, so an
	// unchanged list is not torn down and rebuilt on every policy update.
	chipIDs           []string
	procChipIDs       []string
	shownCountryRules []string
	shownProcessRules []string

	editorMu  sync.Mutex
	editorWin application.Window

	collapsed *fluidui.Property[bool]
	sidebar   *fluidui.Sidebar
}

func newUIState(svc *AppService, app *application.App) *uiState {
	st := svc.Status()
	s := &uiState{
		svc:              svc,
		app:              app,
		status:           fluidui.NewProperty(st),
		policy:           fluidui.NewProperty(st.Policy),
		profileSel:       fluidui.NewProperty(st.Profile),
		rateRx:           fluidui.NewProperty("0 B/s"),
		rateTx:           fluidui.NewProperty("0 B/s"),
		logs:             fluidui.NewProperty(svc.GetLogs()),
		profiles:         fluidui.NewProperty(svc.ListProfiles()),
		profilesView:     fluidui.NewProperty([]ProfileInfo{}),
		countries:        fluidui.NewProperty(svc.GetCountries()),
		processes:        fluidui.NewProperty([]ProcessInfo{}),
		testRes:          fluidui.NewProperty(svc.GetTestResults()),
		testing:          fluidui.NewProperty(map[string]bool{}),
		procQuery:        fluidui.NewProperty(""),
		countryQuery:     fluidui.NewProperty(""),
		ipQuery:          fluidui.NewProperty(""),
		ipResult:         fluidui.NewProperty(""),
		editName:         fluidui.NewProperty(""),
		editText:         fluidui.NewProperty(""),
		editingProfile:   fluidui.NewProperty(""),
		renaming:         fluidui.NewProperty(""),
		renameValue:      fluidui.NewProperty(""),
		sortKey:          fluidui.NewProperty("name"),
		sortAsc:          fluidui.NewProperty(true),
		manualProc:       fluidui.NewProperty(""),
		presets:          svc.GetPresets(),
		presetPolicies:   svc.GetPresetPolicies(),
		nav:              fluidui.NewNav("overview"),
		lastServerPolicy: st.Policy,
		collapsed:        fluidui.NewProperty(false),
	}
	s.recalcProfiles()
	go func() {
		s.processes.Set(s.svc.GetProcesses())
	}()
	return s
}

// onStatus applies one status event: state, derived rate and profile selection.
func (s *uiState) onStatus(st Status) {
	s.rateMu.Lock()
	if st.Connected && s.prevConnected && !s.prevAt.IsZero() {
		dt := time.Since(s.prevAt).Seconds()
		if dt >= 0.2 {
			var rx, tx uint64
			if st.RxBytes >= s.prevRx {
				rx = st.RxBytes - s.prevRx
			}
			if st.TxBytes >= s.prevTx {
				tx = st.TxBytes - s.prevTx
			}
			s.rateRx.Set(fmtSpeed(int64(float64(rx) / dt)))
			s.rateTx.Set(fmtSpeed(int64(float64(tx) / dt)))
		}
	} else {
		s.rateRx.Set("0 B/s")
		s.rateTx.Set("0 B/s")
	}
	s.prevConnected = st.Connected
	s.prevRx, s.prevTx = st.RxBytes, st.TxBytes
	s.prevAt = time.Now()
	s.rateMu.Unlock()

	s.status.Set(st)
	s.setServerPolicy(st.Policy)
	s.profileSel.Set(st.Profile)
}

// setServerPolicy applies a policy the service reported, leaving unsaved local
// edits alone until the service's policy actually changes.
func (s *uiState) setServerPolicy(p router.Policy) {
	s.policyMu.Lock()
	changed := !reflect.DeepEqual(p, s.lastServerPolicy)
	if changed {
		s.lastServerPolicy = p
	}
	s.policyMu.Unlock()
	if changed {
		s.policy.Set(p)
	}
}

func (s *uiState) onLog(entry LogEntry) {
	s.logs.Update(func(list []LogEntry) []LogEntry {
		list = append(list, entry)
		if len(list) > 300 {
			list = list[len(list)-300:]
		}
		return list
	})
}

func (s *uiState) post(fn func()) {
	s.uiMu.Lock()
	ui := s.ui
	s.uiMu.Unlock()
	if ui != nil {
		ui.Post(fn)
	}
}

func (s *uiState) enqueue(name string, run func() error) {
	s.uiMu.Lock()
	ui := s.ui
	s.uiMu.Unlock()
	if ui != nil {
		ui.Enqueue(fluidui.Action{Name: name, Run: run})
	}
}

// syncCountryChips rebuilds the selected-country chips. Runs on the UI thread.
func (s *uiState) syncCountryChips(codes []string) {
	if slices.Equal(codes, s.shownCountryRules) {
		return
	}
	s.uiMu.Lock()
	ui := s.ui
	s.uiMu.Unlock()
	if ui == nil {
		return
	}
	for _, id := range s.chipIDs {
		_ = ui.RemoveTree(id)
	}
	s.chipIDs = nil
	s.shownCountryRules = nil
	if len(codes) == 0 {
		return
	}
	names := make(map[string]string, len(s.countries.Get()))
	for _, c := range s.countries.Get() {
		names[c.Code] = c.Name
	}
	elems := make([]fluidui.Element, 0, len(codes))
	for _, code := range codes {
		label := code
		if name := names[code]; name != "" {
			label = name + " " + code
		}
		c := code
		elems = append(elems, fluidui.NewButton(label, fluidui.ButtonProps{
			Variant: fluidui.Outline,
			Icons:   fluidui.IconSlots{Trailing: lucide.X},
			OnClick: func() {
				s.enqueue("移除国家规则", func() error {
					pol := s.policy.Get()
					pol.CountryRules = toggleRule(pol.CountryRules, c, false)
					return s.savePolicy(pol)
				})
			},
		}).ID("country-chip-"+code).Height(fluidui.Px(26)).WithTooltip("移除 "+label))
		s.chipIDs = append(s.chipIDs, "country-chip-"+code)
	}
	_ = ui.AddChildTree("country-chips", elems...)
	s.shownCountryRules = append([]string(nil), codes...)
}

// syncProcessChips rebuilds the selected-process chips. Runs on the UI thread.
func (s *uiState) syncProcessChips(rules []string) {
	if slices.Equal(rules, s.shownProcessRules) {
		return
	}
	s.uiMu.Lock()
	ui := s.ui
	s.uiMu.Unlock()
	if ui == nil {
		return
	}
	for _, id := range s.procChipIDs {
		_ = ui.RemoveTree(id)
	}
	s.procChipIDs = nil
	s.shownProcessRules = nil
	if len(rules) == 0 {
		return
	}
	elems := make([]fluidui.Element, 0, len(rules))
	for i, rule := range rules {
		label := shortRule(rule)
		r := rule
		id := fmt.Sprintf("process-chip-%d", i)
		elems = append(elems, fluidui.NewButton(label, fluidui.ButtonProps{
			Variant: fluidui.Outline,
			Icons:   fluidui.IconSlots{Trailing: lucide.X},
			OnClick: func() {
				s.enqueue("移除进程规则", func() error {
					pol := s.policy.Get()
					pol.ProcessRules = toggleRule(pol.ProcessRules, r, true)
					return s.savePolicy(pol)
				})
			},
		}).ID(id).Height(fluidui.Px(26)).WithTooltip("移除 "+rule))
		s.procChipIDs = append(s.procChipIDs, id)
	}
	_ = ui.AddChildTree("process-chips", elems...)
	s.shownProcessRules = append([]string(nil), rules...)
}

// shortRule labels a process chip with just the executable name; directory
// rules keep a trailing separator. The tooltip has the full rule.
func shortRule(rule string) string {
	rule = strings.TrimSpace(rule)
	if rule == "" {
		return rule
	}
	dir := strings.HasSuffix(rule, `\`) || strings.HasSuffix(rule, "/")
	base := procLabel(strings.TrimRight(rule, `\/`))
	if base == "未知进程" {
		return rule
	}
	if dir {
		return base + `\`
	}
	return base
}

func (s *uiState) toast(msg string) {
	s.post(func() {
		if s.toaster != nil {
			_, _ = s.toaster.Add(fluidui.ToastOptions{Title: msg})
		}
	})
}

func (s *uiState) refreshProfiles() {
	s.profiles.Set(s.svc.ListProfiles())
	s.testRes.Set(s.svc.GetTestResults())
	s.recalcProfiles()
}

func (s *uiState) recalcProfiles() {
	list := append([]ProfileInfo(nil), s.profiles.Get()...)
	key := s.sortKey.Get()
	asc := s.sortAsc.Get()
	lowerNames := make([]string, len(list))
	for i := range list {
		lowerNames[i] = strings.ToLower(list[i].Name)
	}
	if key == "latency" {
		res := s.testRes.Get()
		latency := func(p ProfileInfo) int {
			if r, ok := res[p.Name]; ok && r.LatencyMs >= 0 {
				return r.LatencyMs
			}
			return -1
		}
		sort.SliceStable(list, func(i, j int) bool {
			la, lb := latency(list[i]), latency(list[j])
			if la < 0 || lb < 0 {
				if la < 0 && lb < 0 {
					return lowerNames[i] < lowerNames[j]
				}
				return lb < 0
			}
			if la == lb {
				return lowerNames[i] < lowerNames[j]
			}
			if asc {
				return la < lb
			}
			return la > lb
		})
	} else {
		vals := make([]string, len(list))
		for i := range list {
			switch key {
			case "address":
				vals[i] = strings.ToLower(list[i].Address)
			case "endpoint":
				vals[i] = strings.ToLower(list[i].Endpoint)
			default:
				vals[i] = lowerNames[i]
			}
		}
		sort.SliceStable(list, func(i, j int) bool {
			c := strings.Compare(vals[i], vals[j])
			if asc {
				return c < 0
			}
			return c > 0
		})
	}
	s.profilesView.Set(list)
}

// savePolicy persists and applies a policy, then mirrors what the service kept.
func (s *uiState) savePolicy(p router.Policy) error {
	if err := s.svc.SavePolicy(p); err != nil {
		s.policy.Set(s.svc.Status().Policy)
		return err
	}
	s.setServerPolicy(s.svc.Status().Policy)
	return nil
}

func (s *uiState) setTesting(name string, on bool) {
	s.testing.Update(func(m map[string]bool) map[string]bool {
		next := make(map[string]bool, len(m)+1)
		for k, v := range m {
			next[k] = v
		}
		if on {
			next[name] = true
		} else {
			delete(next, name)
		}
		return next
	})
}

func (s *uiState) testOne(name string) {
	s.setTesting(name, true)
	res := s.svc.TestProfile(name)
	s.setTesting(name, false)
	s.testRes.Update(func(m map[string]ProfileTestResult) map[string]ProfileTestResult {
		next := make(map[string]ProfileTestResult, len(m)+1)
		for k, v := range m {
			next[k] = v
		}
		next[name] = res
		return next
	})
	s.recalcProfiles()
}

func (s *uiState) commitRename() error {
	old := s.renaming.Get()
	if old == "" {
		return nil
	}
	if err := s.svc.RenameProfile(old, s.renameValue.Get()); err != nil {
		return err
	}
	s.renaming.Set("")
	s.refreshProfiles()
	s.toast("已重命名")
	return nil
}

func (s *uiState) newView() (*window.View, error) {
	look, ok := skins.Lookup(skins.Borealis)
	if !ok {
		return nil, fmt.Errorf("unknown skin %q", skins.Borealis)
	}
	ui := fluidui.NewUI()
	ui.SetSkin(look.Skin)
	if err := ui.AddTree(s.build()); err != nil {
		return nil, err
	}
	// The sidebar's built-in collapse button stays hidden: the expanded footer
	// carries its own toggle next to the admin status, and while collapsed the
	// footer is hidden, so an expand button is appended to the sidebar root as
	// the last child (on top) at the bottom-right corner. The same pass attaches
	// Lucide icons to the built-in sidebar item buttons.
	itemIcons := map[string]lucide.Icon{
		"overview": lucide.LayoutDashboard,
		"rules":    lucide.Waypoints,
		"config":   lucide.SlidersHorizontal,
		"logs":     lucide.ScrollText,
	}
	for _, info := range ui.Inspect() {
		if strings.HasSuffix(info.ID, "::toggle") {
			toggle, ok := ui.Lookup(info.ID)
			if !ok {
				continue
			}
			toggle.Hidden = true
			if toggle.Parent != "" {
				if err := ui.AddChildTree(toggle.Parent, s.expandToggle()); err != nil {
					return nil, err
				}
			}
			continue
		}
		if i := strings.LastIndex(info.ID, "::item:"); i >= 0 {
			if icon, ok := itemIcons[info.ID[i+len("::item:"):]]; ok {
				if w, ok := ui.Lookup(info.ID); ok {
					w.Icons = fluidui.IconSlots{Leading: icon}
				}
			}
		}
	}
	s.uiMu.Lock()
	s.ui = ui
	s.uiMu.Unlock()
	s.syncCountryChips(s.policy.Get().CountryRules)
	s.syncProcessChips(s.policy.Get().ProcessRules)
	s.policy.Watch(func(p router.Policy) {
		codes := append([]string(nil), p.CountryRules...)
		rules := append([]string(nil), p.ProcessRules...)
		s.post(func() {
			s.syncCountryChips(codes)
			s.syncProcessChips(rules)
		})
	})
	view := &window.View{UI: ui, Theme: look.Light}
	view.FollowSystemTheme(look.Light, look.Dark)
	return view, nil
}

const newProfileTemplate = "[Interface]\nPrivateKey = \nAddress = 10.8.0.2/32\nDNS = 1.1.1.1\nJc = 4\n\n[Peer]\nPublicKey = \nEndpoint = \nAllowedIPs = 0.0.0.0/0\n"

// presetShortNames labels the six presets in one row; the full name and
// description stay in the tooltip.
var presetShortNames = map[string]string{
	"global":          "全局代理",
	"direct":          "全局直连",
	"cn-direct":       "国内直连",
	"cn-only":         "仅国内",
	"process-include": "仅指定进程",
	"process-exclude": "进程直连",
}

// openEditor loads a profile (or the blank template) and shows the paste-import
// window, focusing it if it is already open.
func (s *uiState) openEditor(profile string) error {
	content := newProfileTemplate
	if profile != "" {
		c, err := s.svc.GetProfileContent(profile)
		if err != nil {
			return err
		}
		content = c
	}
	s.editingProfile.Set(profile)
	s.editName.Set(profile)
	s.editText.Set(content)
	s.showEditorWindow()
	return nil
}

func (s *uiState) showEditorWindow() {
	s.editorMu.Lock()
	win := s.editorWin
	s.editorMu.Unlock()
	if win != nil {
		win.Focus()
		return
	}
	w := s.app.Window.NewFluidUIWindow(application.FluidUIWindowOptions{
		Title:     "AmneziaWG 配置",
		Width:     620,
		Height:    560,
		MinWidth:  480,
		MinHeight: 420,
		Content:   window.Retained(s.newEditorView),
	})
	w.OnWindowEvent(events.Common.WindowClosing, func(_ *application.WindowEvent) {
		s.editorMu.Lock()
		s.editorWin = nil
		s.editorMu.Unlock()
		s.editingProfile.Set("")
	})
	s.editorMu.Lock()
	s.editorWin = w
	s.editorMu.Unlock()
}

func (s *uiState) closeEditorWindow() {
	s.editorMu.Lock()
	win := s.editorWin
	s.editorMu.Unlock()
	if win != nil {
		win.Close()
	}
}

func (s *uiState) newEditorView() (*window.View, error) {
	look, ok := skins.Lookup(skins.Borealis)
	if !ok {
		return nil, fmt.Errorf("unknown skin %q", skins.Borealis)
	}
	ui := fluidui.NewUI()
	ui.SetSkin(look.Skin)
	root := fluidui.FlexColumn(
		fluidui.Text("").BindText(fluidui.Computed(s.editingProfile, func(n string) string {
			if n == "" {
				return "粘贴导入 AmneziaWG 配置"
			}
			return "编辑配置：" + n
		})).FontSize(16).Weight(600),
		uiHint("粘贴完整的 AmneziaWG .conf 内容，保存时会校验并立即启用。"),
		fluidui.Text("配置名称").FontSize(11).Muted(),
		fluidui.Input().ID("edit-name").Placeholder("配置名称，如 myserver").BindValue(s.editName).Fluid(),
		fluidui.Text("配置内容").FontSize(11).Muted(),
		fluidui.Textarea().ID("edit-text").BindValue(s.editText).Fluid().Grow(1).MinHeight(fluidui.Px(220)).
			Placeholder("[Interface]\nPrivateKey = ...\nAddress = 10.8.0.2/32\nJc = 4\n...\n\n[Peer]\nPublicKey = ...\nEndpoint = ...\nAllowedIPs = 0.0.0.0/0"),
		fluidui.FlexRow(
			fluidui.Button("取消").Variant(fluidui.Outline).OnClick(func() { s.closeEditorWindow() }),
			fluidui.Button("保存并启用").Variant(fluidui.Default).BindEnabled(
				fluidui.Computed(s.editText, func(t string) bool { return strings.TrimSpace(t) != "" })).
				Do(s.saveProfile),
		).Gap(8).Justify(fluidui.JustifyEnd).Fluid(),
	).Padding(20).Gap(10).Fill()
	if err := ui.AddTree(root); err != nil {
		return nil, err
	}
	view := &window.View{UI: ui, Theme: look.Light}
	view.FollowSystemTheme(look.Light, look.Dark)
	return view, nil
}

func (s *uiState) saveProfile() error {
	name := strings.TrimSpace(s.editName.Get())
	if name == "" {
		name = s.editingProfile.Get()
	}
	if name == "" {
		name = "profile"
	}
	if s.editingProfile.Get() == "" {
		if existing := sanitizeProfileName(name); s.svc.profileExists(existing) {
			s.toast("配置已存在，未导入：" + existing)
			return nil
		}
		if dup := s.svc.findDuplicateProfile(s.editText.Get()); dup != "" {
			s.toast("配置内容与已有配置相同，未导入：" + dup)
			return nil
		}
	}
	if err := s.svc.ImportConfig(name, s.editText.Get()); err != nil {
		return err
	}
	s.editingProfile.Set("")
	s.editName.Set("")
	s.editText.Set("")
	s.refreshProfiles()
	s.toast("配置已保存并启用")
	s.closeEditorWindow()
	return nil
}

func (s *uiState) build() fluidui.Element {
	var sidebar *fluidui.Sidebar
	footer := fluidui.FlexRow(
		s.adminBlock(),
		s.collapseToggle(func() {
			if sidebar != nil {
				_ = sidebar.Toggle()
			}
		}),
	).Gap(6).Align(fluidui.AlignCenter).Fluid()
	sidebarElem := fluidui.NewSidebar(fluidui.SidebarOptions{
		Header: []fluidui.Element{s.connBlock()},
		Footer: []fluidui.Element{footer},
		Items: []fluidui.SidebarItem{
			{Value: "overview", Text: "概览"},
			{Value: "rules", Text: "分流"},
			{Value: "config", Text: "配置"},
			{Value: "logs", Text: "日志"},
		},
		Active: "overview",
		Width:  200,
		OnChange: func(st fluidui.SidebarState) {
			s.collapsed.Set(st.Collapsed)
		},
	}).Into(&sidebar).BindValue(s.nav)
	s.sidebar = sidebar

	pages := fluidui.Pages(s.nav).
		Page("overview", s.overviewPage()).
		Page("rules", s.rulesPage()).
		Page("config", s.configPage()).
		Page("logs", s.logsPage())

	return fluidui.FlexRow(
		sidebarElem,
		fluidui.FlexColumn(pages).Grow(1).Fill().Background(fluidui.Solid(fluidui.ColorBackground)),
		fluidui.NewToaster(fluidui.ToasterOptions{Position: fluidui.ToastBottomRight}).Into(&s.toaster),
	).Fill()
}

// collapseToggle is the footer's collapse button, at the right of the admin status.
func (s *uiState) collapseToggle(onClick func()) fluidui.Element {
	return fluidui.NewButton("", fluidui.ButtonProps{
		Variant: fluidui.Ghost, IconOnly: true,
		Icons:   fluidui.IconSlots{Leading: lucide.PanelLeftClose},
		OnClick: onClick,
	}).ID("collapse-toggle").WithTooltip("折叠侧栏")
}

// expandToggle is the collapsed sidebar's expand button at the bottom-right.
func (s *uiState) expandToggle() fluidui.Element {
	return fluidui.NewButton("", fluidui.ButtonProps{
		Variant: fluidui.Ghost, IconOnly: true,
		Icons: fluidui.IconSlots{Leading: lucide.PanelLeftOpen},
		OnClick: func() {
			if s.sidebar != nil {
				_ = s.sidebar.Toggle()
			}
		},
	}).ID("expand-toggle").BindVisible(s.collapsed).WithTooltip("展开侧栏").
		WithFlex(fluidui.FlexStyle{Position: fluidui.Absolute, Right: fluidui.Px(8), Bottom: fluidui.Px(8),
			Width: fluidui.Px(32), Height: fluidui.Px(32), NoShrink: true})
}

func (s *uiState) connBlock() fluidui.Element {
	connected := fluidui.Computed(s.status, func(st Status) bool { return st.Connected })
	notConnected := fluidui.Computed(s.status, func(st Status) bool { return !st.Connected })
	canConnect := fluidui.Computed(s.status, func(st Status) bool { return !st.Connected && st.Profile != "" })
	profileOpts := fluidui.Computed(s.profiles, func(ps []ProfileInfo) []fluidui.SelectOption {
		out := make([]fluidui.SelectOption, 0, len(ps))
		for _, p := range ps {
			out = append(out, fluidui.SelectOption{Value: p.Name, Label: p.Name})
		}
		return out
	})
	profileSelect := fluidui.Select().ID("profile-select").
		Placeholder("未选择配置").
		BindOptions(profileOpts).
		BindValue(s.profileSel).
		Do(func() error {
			name := s.profileSel.Get()
			if name == "" || name == s.status.Get().Profile {
				return nil
			}
			if err := s.svc.SelectProfile(name); err != nil {
				return err
			}
			s.refreshProfiles()
			s.toast("已切换到 " + name)
			return nil
		}).Fluid()
	return fluidui.FlexColumn(
		profileSelect,
		fluidui.Button("连接 VPN").ID("connect").BindVisible(notConnected).BindEnabled(canConnect).Fluid().
			Do(func() error {
				if err := s.svc.Connect(); err != nil {
					return err
				}
				s.toast("隧道已启动")
				return nil
			}),
		fluidui.Button("断开连接").ID("disconnect").Variant(fluidui.Destructive).BindVisible(connected).Fluid().
			Do(func() error {
				if err := s.svc.Disconnect(); err != nil {
					return err
				}
				s.toast("已断开")
				return nil
			}),
	).Gap(6)
}

func (s *uiState) adminBlock() fluidui.Element {
	isAdmin := fluidui.Computed(s.status, func(st Status) bool { return st.Admin })
	notAdmin := fluidui.Computed(s.status, func(st Status) bool { return !st.Admin })
	return fluidui.FlexColumn(
		fluidui.Text("● 管理员权限").FontSize(11).Weight(600).Tone(fluidui.ToneSuccess).BindVisible(isAdmin),
		fluidui.Text("▲ 非管理员（无法启动隧道）").FontSize(11).Weight(600).Tone(fluidui.ToneWarning).BindVisible(notAdmin),
		fluidui.Button("以管理员身份重启").Variant(fluidui.Outline).Small().BindVisible(notAdmin).
			Do(func() error {
				if err := s.svc.RestartAsAdmin(); err != nil {
					return err
				}
				s.toast("正在以管理员权限重启…")
				return nil
			}),
	).Gap(6).Grow(1)
}

func (s *uiState) currentPreset() fluidui.Ref[string] {
	return fluidui.Computed(s.policy, func(pol router.Policy) string {
		for _, p := range s.presets {
			if pp, ok := s.presetPolicies[p.ID]; ok && policyMatches(pol, pp) {
				return p.Name
			}
		}
		return "自定义策略"
	})
}

func (s *uiState) overviewPage() fluidui.Element {
	routeWarn := fluidui.Computed(s.status, func(st Status) bool { return st.Connected && !st.DefaultRouteOK })
	lastErr := fluidui.Computed(s.status, func(st Status) bool { return st.LastError != "" && !st.Connected })

	banner := func(visible fluidui.Ref[bool], text fluidui.Ref[string]) fluidui.Element {
		return fluidui.FlexRow(
			fluidui.Text("").BindText(text).FontSize(12).Weight(600).Grow(1),
		).Padding(10).Radius(8).Fluid().
			Background(fluidui.Solid(fluidui.ColorCard)).
			Border(1, fluidui.Solid(fluidui.ColorDestructive)).
			BindVisible(visible)
	}

	statusCell := func(label string, value fluidui.Ref[string], grow float64, tone fluidui.Tone) fluidui.Element {
		return fluidui.FlexColumn(
			fluidui.Text(label).FontSize(10).Muted().Truncate(),
			fluidui.Text("").BindText(value).FontSize(12).Weight(600).Tone(tone).Truncate(),
		).Gap(3).Padding(8, 10).Grow(grow).Basis(fluidui.Px(0)).MinWidth(fluidui.Px(0)).
			Radius(10).Background(fluidui.Solid(fluidui.ColorCard)).
			Border(1, fluidui.Solid(fluidui.ColorBorder)).
			Shadow(fluidui.Elevation(1)...).
			WithTooltipContent(fluidui.Text("").BindText(value).FontSize(11))
	}
	statusCellDual := func(label string, on, off fluidui.Ref[string], onVis fluidui.Ref[bool], onTone, offTone fluidui.Tone, grow float64) fluidui.Element {
		offVis := fluidui.Computed(onVis, func(b bool) bool { return !b })
		return fluidui.FlexColumn(
			fluidui.Text(label).FontSize(10).Muted().Truncate(),
			fluidui.FlexRow(
				fluidui.Text("").BindText(on).FontSize(12).Weight(600).Tone(onTone).Truncate().BindVisible(onVis),
				fluidui.Text("").BindText(off).FontSize(12).Weight(600).Tone(offTone).Truncate().BindVisible(offVis),
			).Gap(0).MinWidth(fluidui.Px(0)),
		).Gap(3).Padding(8, 10).Grow(grow).Basis(fluidui.Px(0)).MinWidth(fluidui.Px(0)).
			Radius(10).Background(fluidui.Solid(fluidui.ColorCard)).
			Border(1, fluidui.Solid(fluidui.ColorBorder)).
			Shadow(fluidui.Elevation(1)...)
	}

	latencyRef := fluidui.Computed(s.status, func(st Status) string {
		if !st.Connected {
			return "—"
		}
		if st.LatencyMs < 0 {
			return "超时"
		}
		return fmt.Sprintf("%d ms", st.LatencyMs)
	})
	handshakeRef := fluidui.Computed(s.status, func(st Status) string {
		if !st.Connected {
			return "—"
		}
		if st.HandshakeAge < 0 {
			return "等待中"
		}
		if st.HandshakeAge <= 3 {
			return "刚刚"
		}
		return fmt.Sprintf("%d 秒前", st.HandshakeAge)
	})
	ratePair := fluidui.Computed2(s.rateRx, s.rateTx, func(rx, tx string) string {
		return rx + " / " + tx
	})
	latencyPair := fluidui.Computed2(latencyRef, handshakeRef, func(lat, hs string) string {
		if lat == "—" {
			return "—"
		}
		return lat + " · " + hs
	})
	connectedRef := fluidui.Computed(s.status, func(st Status) bool { return st.Connected })
	routeOKRef := fluidui.Computed(s.status, func(st Status) bool { return st.Connected && st.DefaultRouteOK })
	statusRow := fluidui.FlexRow(
		statusCellDual("状态",
			fluidui.Computed(s.status, func(st Status) string { return "● 已连接" }),
			fluidui.Computed(s.status, func(st Status) string { return "○ 未连接" }),
			connectedRef, fluidui.ToneSuccess, fluidui.ToneMuted, 1).MinWidth(fluidui.Px(72)),
		statusCell("隧道", fluidui.Computed(s.status, func(st Status) string {
			if !st.Connected {
				return "—"
			}
			return fmt.Sprintf("%s · %s · %s", st.Interface, st.TunnelIP, fmtUptime(st.Uptime))
		}), 3, fluidui.ToneInfo),
		statusCell("下行 / 上行", ratePair, 2, fluidui.ToneTeal),
		statusCell("延迟 / 握手", latencyPair, 2, fluidui.ToneWarning),
		statusCellDual("路由",
			fluidui.Computed(s.status, func(st Status) string { return "已接管" }),
			fluidui.Computed(s.status, func(st Status) string {
				if st.Connected {
					return "未接管"
				}
				return "—"
			}),
			routeOKRef, fluidui.ToneSuccess, fluidui.ToneWarning, 1.4),
		statusCell("VPN / 直连", fluidui.Computed(s.status, func(st Status) string {
			return fmt.Sprintf("%s / %s", fmtBytes(int64(st.Stats.VPNBytes)), fmtBytes(int64(st.Stats.DirectBytes)))
		}), 2, fluidui.TonePurple),
		statusCell("NAT / 出口", fluidui.Computed(s.status, func(st Status) string {
			return fmt.Sprintf("%d · %s", st.Stats.ActiveNAT, dash(st.PhysicalName))
		}), 1.6, fluidui.ToneInfo),
	).Gap(6).Fluid()

	presetCards := make([]fluidui.Element, 0, len(s.presets))
	for _, p := range s.presets {
		preset := p
		short := presetShortNames[preset.ID]
		if short == "" {
			short = preset.Name
		}
		presetCards = append(presetCards, fluidui.Button("").ID("preset-"+preset.ID).
			Variant(fluidui.Outline).
			Grow(1).Basis(fluidui.Px(0)).MinWidth(fluidui.Px(0)).
			BindText(fluidui.Computed(s.policy, func(pol router.Policy) string {
				if policyMatches(pol, s.presetPolicies[preset.ID]) {
					return "✓ " + short
				}
				return short
			})).
			WithTooltip(preset.Name+"："+preset.Description).
			Do(func() error {
				pol, err := s.svc.ApplyPreset(preset.ID)
				if err != nil {
					return err
				}
				s.setServerPolicy(pol)
				s.toast("已应用：" + preset.Name)
				return nil
			}))
	}
	presetsRow := fluidui.FlexRow(presetCards...).Gap(6).Fluid()

	decisionsEmpty := fluidui.Computed(s.status, func(st Status) bool {
		return len(st.Decisions) == 0
	})
	decisionAt := func(st Status, idx int) (router.Decision, bool) {
		i := len(st.Decisions) - 1 - idx
		if i < 0 || i >= len(st.Decisions) {
			return router.Decision{}, false
		}
		return st.Decisions[i], true
	}
	decisionRows := make([]fluidui.Element, 0, 12)
	for idx := range 12 {
		vis := fluidui.Computed(s.status, func(st Status) bool {
			_, ok := decisionAt(st, idx)
			return ok
		})
		field := func(get func(router.Decision) string) fluidui.Ref[string] {
			return fluidui.Computed(s.status, func(st Status) string {
				d, ok := decisionAt(st, idx)
				if !ok {
					return ""
				}
				return get(d)
			})
		}
		decisionRows = append(decisionRows, fluidui.FlexRow(
			fluidui.Text("").BindText(field(func(d router.Decision) string { return d.Time })).FontSize(11).Muted().Width(fluidui.Px(64)).Truncate(),
			fluidui.Text("").BindText(field(func(d router.Decision) string {
				if d.VPN {
					return "VPN"
				}
				return "直连"
			})).FontSize(11).Weight(600).Width(fluidui.Px(34)),
			fluidui.Text("").BindText(field(func(d router.Decision) string { return d.Dest })).FontSize(12).Width(fluidui.Px(160)).Truncate(),
			fluidui.Text("").BindText(field(func(d router.Decision) string { return dash(d.Country) })).FontSize(12).Width(fluidui.Px(32)),
			fluidui.Text("").BindText(field(func(d router.Decision) string { return procLabel(d.Process) })).FontSize(12).Grow(1).Truncate(),
			fluidui.Text("").BindText(field(func(d router.Decision) string { return fmtBytes(int64(d.Bytes)) })).FontSize(11).Muted(),
		).Gap(8).Align(fluidui.AlignCenter).BindVisible(vis))
	}
	decisionsPanel := uiPanel(append([]fluidui.Element{
		fluidui.Text("暂无分流记录。访问网页或运行联网程序后，这里会显示目标 IP、进程、国家与走向。").
			FontSize(12).Muted().BindVisible(decisionsEmpty),
	}, decisionRows...)...)

	return fluidui.FlexColumn(
		banner(routeWarn, fluidui.Computed(s.status, func(st Status) string {
			return fmt.Sprintf("默认路由未接管：系统默认路由仍未指向隧道网卡（当前有效 Metric %d），代理不会生效。请断开后重新连接；若仍失败，请检查是否有其他 VPN 或路由策略覆盖了默认路由。", st.DefaultRouteEffective)
		})),
		uiTitle("运行状态"),
		statusRow,
		fluidui.FlexRow(
			uiTitle("分流预设"),
			fluidui.Text("当前：").FontSize(12).Muted(),
			fluidui.Text("").BindText(s.currentPreset()).FontSize(12).Weight(600),
		).Gap(6).Align(fluidui.AlignCenter),
		presetsRow,
		fluidui.FlexRow(
			uiTitle("最近分流决策"),
			fluidui.Text("最新 12 条").FontSize(11).Muted(),
		).Gap(8).Align(fluidui.AlignCenter),
		decisionsPanel,
		banner(lastErr, fluidui.Computed(s.status, func(st Status) string {
			return "连接失败：" + st.LastError
		})),
	).Padding(20).Gap(8).Fill()
}

func (s *uiState) reversedLogs() fluidui.Ref[[]LogEntry] {
	return fluidui.Computed(s.logs, func(list []LogEntry) []LogEntry {
		out := make([]LogEntry, 0, len(list))
		for i := len(list) - 1; i >= 0; i-- {
			out = append(out, list[i])
		}
		return out
	})
}

func (s *uiState) rulesPage() fluidui.Element {
	tab := fluidui.NewProperty("process")
	tabBtn := func(value, label string) fluidui.Element {
		return fluidui.Button("").Variant(fluidui.Outline).
			BindText(fluidui.Computed(tab, func(v string) string {
				if v == value {
					return "✓ " + label
				}
				return label
			})).
			OnClick(func() { tab.Set(value) })
	}
	tabs := fluidui.FlexRow(
		tabBtn("process", "进程分流"),
		tabBtn("country", "国家分流"),
	).Gap(6)
	pages := fluidui.Pages(tab).
		Page("process", s.processRulesContent()).
		Page("country", s.countryRulesContent())
	return fluidui.FlexColumn(
		tabs,
		fluidui.FlexColumn(pages).Grow(1).Fill(),
	).Padding(20).Gap(10).Fill()
}

func (s *uiState) processRulesContent() fluidui.Element {
	modeRef := fluidui.Lens(s.policy,
		func(p router.Policy) string { return string(p.ProcessMode) },
		func(p router.Policy, v string) router.Policy {
			p.ProcessMode = router.RuleMode(v)
			return p
		})
	processFirstRef := fluidui.Lens(s.policy,
		func(p router.Policy) bool { return p.ProcessFirst },
		func(p router.Policy, v bool) router.Policy {
			p.ProcessFirst = v
			return p
		})
	bypassLANRef := fluidui.Lens(s.policy,
		func(p router.Policy) bool { return p.BypassLAN },
		func(p router.Policy, v bool) router.Policy {
			p.BypassLAN = v
			return p
		})
	save := func() error { return s.savePolicy(s.policy.Get()) }

	modeSelect := fluidui.Select().ID("process-mode").BindValue(modeRef).
		Options([]fluidui.SelectOption{
			{Value: string(router.ModeOff), Label: "关闭"},
			{Value: string(router.ModeInclude), Label: "仅名单内进程走 VPN（白名单）"},
			{Value: string(router.ModeExclude), Label: "名单内进程直连（黑名单）"},
		}).Do(save).Width(fluidui.Px(280))

	toolbar := fluidui.FlexRow(
		fluidui.Text("模式").FontSize(12).Muted(),
		modeSelect,
		fluidui.FlexRow(
			fluidui.Checkbox().ID("process-first").BindChecked(processFirstRef).Do(save),
			fluidui.Text("进程优先于国家").FontSize(12),
		).Gap(6).Align(fluidui.AlignCenter),
		fluidui.FlexRow(
			fluidui.Checkbox().ID("bypass-lan").BindChecked(bypassLANRef).Do(save),
			fluidui.Text("局域网直连").FontSize(12),
		).Gap(6).Align(fluidui.AlignCenter),
	).Gap(10).Wrap(fluidui.Wrap).Align(fluidui.AlignCenter)

	noRules := fluidui.Computed(s.policy, func(p router.Policy) bool { return len(p.ProcessRules) == 0 })
	procChips := fluidui.FlexRow().ID("process-chips").Gap(6).Wrap(fluidui.Wrap).Fluid()

	addRow := fluidui.FlexRow(
		fluidui.Input().ID("manual-proc").Placeholder("手动添加进程路径或进程名，如 chrome.exe").
			BindValue(s.manualProc).Grow(1),
		fluidui.Button("添加").Variant(fluidui.Outline).Do(func() error {
			v := strings.TrimSpace(s.manualProc.Get())
			if v == "" {
				return nil
			}
			pol := s.policy.Get()
			if !hasRule(pol.ProcessRules, v, true) {
				pol.ProcessRules = append(pol.ProcessRules, v)
			}
			s.manualProc.Set("")
			return s.savePolicy(pol)
		}),
		fluidui.Button("清空").Variant(fluidui.Outline).Do(func() error {
			pol := s.policy.Get()
			pol.ProcessRules = []string{}
			return s.savePolicy(pol)
		}),
	).Gap(8).Align(fluidui.AlignCenter)

	filtered := fluidui.Computed2(s.processes, s.procQuery, func(ps []ProcessInfo, q string) []ProcessInfo {
		q = strings.ToLower(strings.TrimSpace(q))
		out := make([]ProcessInfo, 0, 120)
		for _, p := range ps {
			if q != "" && !strings.Contains(strings.ToLower(p.Name), q) && !strings.Contains(strings.ToLower(p.Path), q) {
				continue
			}
			out = append(out, p)
			if len(out) >= 120 {
				break
			}
		}
		return out
	})
	procList := fluidui.List(filtered, func(p ProcessInfo) fluidui.Element {
		item := p
		checked := fluidui.Computed(s.policy, func(pol router.Policy) bool {
			return hasRule(pol.ProcessRules, item.Path, true) || hasRule(pol.ProcessRules, item.Name, true)
		})
		return fluidui.FlexRow(
			fluidui.Checkbox().BindChecked(checked).Do(func() error {
				pol := s.policy.Get()
				pol.ProcessRules = toggleProcessRule(pol.ProcessRules, item.Path, item.Name)
				return s.savePolicy(pol)
			}),
			fluidui.Text(item.Name).FontSize(12).Weight(600).Width(fluidui.Px(180)).Truncate(),
			fluidui.Text(memLabel(item.MemoryBytes)).FontSize(11).Muted().Width(fluidui.Px(76)).NoShrink().Truncate().
				WithTooltip(memLabel(item.MemoryBytes)),
			fluidui.Text(item.Path).FontSize(11).Muted().Grow(1).Truncate(),
		).Gap(8).Align(fluidui.AlignCenter)
	}).ID("process-list").Height(fluidui.Px(320))

	searchRow := fluidui.FlexRow(
		fluidui.Input().ID("process-search").Placeholder("搜索进程名或路径…").
			BindValue(s.procQuery).Grow(1),
		fluidui.Button("刷新").Variant(fluidui.Outline).Do(func() error {
			s.processes.Set(s.svc.GetProcesses())
			return nil
		}),
	).Gap(8).Align(fluidui.AlignCenter)

	content := fluidui.FlexColumn(
		uiTitle("进程分流规则"),
		toolbar,
		uiHint("支持完整可执行文件路径、进程名（如 chrome.exe）或以 \\ 结尾的目录。规则即时生效，无需重连；已建立的连接需重新发起。"),
		uiPanel(
			fluidui.Text("").BindText(fluidui.Computed(s.policy, func(p router.Policy) string {
				return fmt.Sprintf("已选规则 (%d)", len(p.ProcessRules))
			})).FontSize(13).Weight(600),
			fluidui.Text("尚未添加进程规则").FontSize(12).Muted().BindVisible(noRules),
			procChips,
			addRow,
		),
		uiPanel(
			fluidui.Text("运行中进程").FontSize(13).Weight(600),
			searchRow,
			procList,
		),
	).Fluid().Gap(10)
	return scrollAreaFill("process", content)
}

func (s *uiState) countryRulesContent() fluidui.Element {
	modeRef := fluidui.Lens(s.policy,
		func(p router.Policy) string { return string(p.CountryMode) },
		func(p router.Policy, v string) router.Policy {
			p.CountryMode = router.RuleMode(v)
			return p
		})
	processFirstRef := fluidui.Lens(s.policy,
		func(p router.Policy) bool { return p.ProcessFirst },
		func(p router.Policy, v bool) router.Policy {
			p.ProcessFirst = v
			return p
		})
	save := func() error { return s.savePolicy(s.policy.Get()) }

	modeSelect := fluidui.Select().ID("country-mode").BindValue(modeRef).
		Options([]fluidui.SelectOption{
			{Value: string(router.ModeOff), Label: "关闭"},
			{Value: string(router.ModeInclude), Label: "仅名单内国家/地区走 VPN"},
			{Value: string(router.ModeExclude), Label: "名单内国家/地区直连"},
		}).Do(save).Width(fluidui.Px(240))

	toolbar := fluidui.FlexRow(
		fluidui.Text("模式").FontSize(12).Muted(),
		modeSelect,
		fluidui.FlexRow(
			fluidui.Checkbox().ID("country-process-first").BindChecked(processFirstRef).Do(save),
			fluidui.Text("进程优先").FontSize(12),
		).Gap(6).Align(fluidui.AlignCenter),
		fluidui.Button("国内直连预设").Variant(fluidui.Outline).Do(func() error {
			pol := s.policy.Get()
			pol.CountryMode = router.ModeExclude
			pol.CountryRules = []string{"CN", "HK", "MO", "TW"}
			return s.savePolicy(pol)
		}),
		fluidui.Button("清空名单").Variant(fluidui.Outline).Do(func() error {
			pol := s.policy.Get()
			pol.CountryRules = []string{}
			return s.savePolicy(pol)
		}),
	).Gap(10).Wrap(fluidui.Wrap).Align(fluidui.AlignCenter)

	selectedCount := fluidui.Computed(s.policy, func(p router.Policy) string {
		return fmt.Sprintf("已选国家 / 地区 (%d)", len(p.CountryRules))
	})
	noCountries := fluidui.Computed(s.policy, func(p router.Policy) bool {
		return len(p.CountryRules) == 0
	})
	chips := fluidui.FlexRow().ID("country-chips").Gap(6).Wrap(fluidui.Wrap).Fluid()

	filtered := fluidui.Computed2(s.countries, s.countryQuery, func(cs []geoip.Country, q string) []geoip.Country {
		q = strings.ToLower(strings.TrimSpace(q))
		if q == "" {
			return cs
		}
		out := make([]geoip.Country, 0, len(cs))
		for _, c := range cs {
			if strings.Contains(strings.ToLower(c.Code), q) ||
				strings.Contains(strings.ToLower(c.Name), q) ||
				strings.Contains(strings.ToLower(c.En), q) {
				out = append(out, c)
			}
		}
		return out
	})
	countryList := fluidui.List(filtered, func(c geoip.Country) fluidui.Element {
		item := c
		checked := fluidui.Computed(s.policy, func(pol router.Policy) bool {
			return hasRule(pol.CountryRules, item.Code, false)
		})
		return fluidui.FlexRow(
			fluidui.Checkbox().BindChecked(checked).Do(func() error {
				pol := s.policy.Get()
				pol.CountryRules = toggleRule(pol.CountryRules, item.Code, false)
				return s.savePolicy(pol)
			}),
			fluidui.Text(item.Code).FontSize(12).Weight(600).Width(fluidui.Px(36)),
			fluidui.Text(item.Name).FontSize(12).Grow(1).Truncate(),
		).Gap(8).Align(fluidui.AlignCenter)
	}).ID("country-list").Height(fluidui.Px(300))

	searchRow := fluidui.FlexRow(
		fluidui.Input().ID("country-search").Placeholder("搜索国家/地区名称或 ISO 代码…").
			BindValue(s.countryQuery).Grow(1),
		fluidui.Button("全选当前").Variant(fluidui.Outline).Do(func() error {
			pol := s.policy.Get()
			for _, c := range filtered.Get() {
				if !hasRule(pol.CountryRules, c.Code, false) {
					pol.CountryRules = append(pol.CountryRules, c.Code)
				}
			}
			return s.savePolicy(pol)
		}),
	).Gap(8).Align(fluidui.AlignCenter)

	ipRow := fluidui.FlexRow(
		fluidui.Input().ID("ip-query").Placeholder("输入 IP，例如 8.8.8.8").
			BindValue(s.ipQuery).Grow(1),
		fluidui.Button("查询").Variant(fluidui.Outline).Do(func() error {
			s.ipResult.Set(s.svc.GeoIPLookup(strings.TrimSpace(s.ipQuery.Get())))
			return nil
		}),
		fluidui.Text("").BindText(s.ipResult).FontSize(12).Weight(600),
	).Gap(8).Align(fluidui.AlignCenter)

	content := fluidui.FlexColumn(
		uiTitle("国家 / 地区分流（离线 GeoIP 库）"),
		toolbar,
		uiHint("按目标 IP 所属国家/地区分流，规则即时生效。可叠加进程规则实现「指定进程 + 指定国家」组合分流。"),
		uiPanel(
			fluidui.FlexRow(
				fluidui.Text("").BindText(selectedCount).FontSize(13).Weight(600),
				fluidui.Text("尚未选择国家/地区").FontSize(12).Muted().BindVisible(noCountries),
			).Gap(8).Align(fluidui.AlignCenter),
			chips,
		),
		uiPanel(searchRow, countryList),
		uiTitle("IP 国家查询"),
		ipRow,
	).Fluid().Gap(10)
	return scrollAreaFill("country", content)
}

func (s *uiState) configPage() fluidui.Element {
	testAll := func() error {
		names := make([]string, 0, len(s.profiles.Get()))
		for _, p := range s.profiles.Get() {
			names = append(names, p.Name)
		}
		go func() {
			sem := make(chan struct{}, 4)
			var wg sync.WaitGroup
			for _, name := range names {
				n := name
				wg.Add(1)
				sem <- struct{}{}
				go func() {
					defer wg.Done()
					defer func() { <-sem }()
					s.testOne(n)
				}()
			}
			wg.Wait()
		}()
		return nil
	}

	importFiles := func() error {
		paths, err := s.app.Dialog.OpenFile().
			SetTitle("选择 AmneziaWG 配置文件").
			CanChooseFiles(true).
			AddFilter("AmneziaWG 配置 (*.conf)", "*.conf").
			PromptForMultipleSelection()
		if err != nil {
			return err
		}
		imported := make([]string, 0, len(paths))
		skipped := make([]string, 0)
		for _, path := range paths {
			name, err := s.svc.ImportConfigFromFile(path)
			if err != nil {
				if errors.Is(err, ErrProfileExists) {
					skipped = append(skipped, name)
					continue
				}
				if len(imported) > 0 || len(skipped) > 0 {
					s.refreshProfiles()
				}
				return err
			}
			imported = append(imported, name)
		}
		if len(imported) > 0 || len(skipped) > 0 {
			s.refreshProfiles()
		}
		switch {
		case len(imported) > 0 && len(skipped) > 0:
			s.toast("已导入：" + strings.Join(imported, "、") + "；已存在跳过：" + strings.Join(skipped, "、"))
		case len(imported) > 0:
			s.toast("已导入配置：" + strings.Join(imported, "、"))
		case len(skipped) > 0:
			s.toast("配置已存在，未导入：" + strings.Join(skipped, "、"))
		}
		return nil
	}

	exportAll := func() error {
		dir, err := s.app.Dialog.OpenFile().
			SetTitle("选择导出目录").
			CanChooseFiles(false).
			CanChooseDirectories(true).
			CanCreateDirectories(true).
			PromptForSingleSelection()
		if err != nil {
			return err
		}
		if dir == "" {
			return nil
		}
		names, err := s.svc.ExportAllConfigs(dir)
		if err != nil {
			return err
		}
		s.toast(fmt.Sprintf("已导出 %d 个配置到 %s", len(names), dir))
		return nil
	}

	sortBtn := func(label, key string) fluidui.Element {
		btn := fluidui.Button(label).Variant(fluidui.Ghost).Small().
			BindText(fluidui.Computed2(s.sortKey, s.sortAsc, func(k string, asc bool) string {
				if k != key {
					return label
				}
				if asc {
					return label + " ▲"
				}
				return label + " ▼"
			})).
			Do(func() error {
				if s.sortKey.Get() == key {
					s.sortAsc.Update(func(b bool) bool { return !b })
				} else {
					s.sortKey.Set(key)
					s.sortAsc.Set(true)
				}
				s.recalcProfiles()
				return nil
			})
		return fluidui.FlexRow(btn).Align(fluidui.AlignCenter).NoShrink()
	}
	hasProfiles := fluidui.Computed(s.profiles, func(ps []ProfileInfo) bool { return len(ps) > 0 })
	columnHeader := fluidui.FlexRow(
		sortBtn("配置", "name").Width(fluidui.Px(130)),
		sortBtn("连接", "endpoint").Grow(1),
		sortBtn("测速", "latency").Width(fluidui.Px(105)),
		fluidui.Text("操作").FontSize(11).Muted().Width(fluidui.Px(220)).NoShrink(),
	).Gap(8).Fluid().Padding(0, 10).BindVisible(hasProfiles)

	profilesList := fluidui.List(s.profilesView, s.profileRow).ID("profiles-list").Grow(1).MinHeight(fluidui.Px(80)).BindVisible(hasProfiles)

	renameRow := fluidui.FlexRow(
		fluidui.Input().ID("rename-input").BindValue(s.renameValue).Grow(1).
			Do(func() error { return s.commitRename() }),
		fluidui.Button("确定").Variant(fluidui.Default).Small().
			Do(func() error { return s.commitRename() }),
		fluidui.Button("取消").Variant(fluidui.Outline).Small().
			OnClick(func() { s.renaming.Set("") }),
	).Gap(6).BindVisible(fluidui.Computed(s.renaming, func(r string) bool { return r != "" }))

	headerRow := fluidui.FlexRow(
		fluidui.Text("").BindText(fluidui.Computed(s.profiles, func(ps []ProfileInfo) string {
			return fmt.Sprintf("已保存配置 (%d)", len(ps))
		})).FontSize(13).Weight(600).Grow(1),
		fluidui.Button("导入 .conf 文件…").Variant(fluidui.Default).Small().Do(importFiles),
		fluidui.Button("粘贴导入配置…").Variant(fluidui.Outline).Small().Do(func() error {
			return s.openEditor("")
		}),
		fluidui.Button("测速全部").Variant(fluidui.Outline).Small().Do(testAll),
		fluidui.Button("导出全部…").Variant(fluidui.Outline).Small().BindEnabled(hasProfiles).Do(exportAll),
	).Gap(8).Align(fluidui.AlignCenter)

	return fluidui.FlexColumn(
		uiTitle("配置文件"),
		uiPanel(
			headerRow,
			uiHint("支持多配置保存与即时切换；连接状态下切换会自动重连隧道。当前已连接的配置测速时会同时测下载速度。"),
			columnHeader,
			renameRow,
			fluidui.Text("尚无配置，请导入 AmneziaWG .conf 文件或粘贴导入配置内容").FontSize(12).Muted().
				BindVisible(fluidui.Computed(s.profiles, func(ps []ProfileInfo) bool { return len(ps) == 0 })),
			profilesList,
		).Grow(1),
	).Padding(20).Gap(10).Fill()
}

func logRow(l LogEntry) fluidui.Element {
	return fluidui.FlexRow(
		fluidui.Text(l.Time).FontSize(11).Muted().Width(fluidui.Px(60)),
		fluidui.Text(strings.ToUpper(l.Level)).FontSize(10).Weight(600).Width(fluidui.Px(44)),
		fluidui.Text(l.Message).FontSize(12).Grow(1).Truncate(),
	).Gap(8)
}

func (s *uiState) logsPage() fluidui.Element {
	empty := fluidui.Computed(s.logs, func(list []LogEntry) bool { return len(list) == 0 })
	hasLogs := fluidui.Computed(s.logs, func(list []LogEntry) bool { return len(list) > 0 })
	list := fluidui.List(s.reversedLogs(), logRow).ID("logs-page").Grow(1).MinHeight(fluidui.Px(80))
	clear := func() error {
		s.svc.ClearLogs()
		s.logs.Set(nil)
		return nil
	}
	copyAll := func() error {
		logs := s.logs.Get()
		if len(logs) == 0 || s.app == nil {
			return nil
		}
		var b strings.Builder
		for i := len(logs) - 1; i >= 0; i-- {
			l := logs[i]
			fmt.Fprintf(&b, "%s %s %s\n", l.Time, strings.ToUpper(l.Level), l.Message)
		}
		if !s.app.Clipboard.SetText(strings.TrimRight(b.String(), "\n")) {
			return fmt.Errorf("无法访问剪贴板")
		}
		s.toast(fmt.Sprintf("已复制 %d 条日志", len(logs)))
		return nil
	}
	return fluidui.FlexColumn(
		fluidui.FlexRow(
			uiTitle("运行日志"),
			fluidui.FlexRow(
				fluidui.Button("复制全部").Variant(fluidui.Outline).Small().BindEnabled(hasLogs).Do(copyAll),
				fluidui.Button("清空").Variant(fluidui.Outline).Small().BindEnabled(hasLogs).Do(clear),
			).Gap(6),
		).Gap(8).Align(fluidui.AlignCenter).Justify(fluidui.SpaceBetween).Fluid(),
		uiPanel(
			fluidui.Text("暂无日志").FontSize(12).Muted().BindVisible(empty),
			list,
		).Grow(1),
	).Padding(20).Gap(10).Fill()
}

func (s *uiState) profileRow(p ProfileInfo) fluidui.Element {
	profile := p
	nameText := fluidui.Computed(s.status, func(st Status) string {
		if st.Profile == profile.Name {
			return profile.Name + " · 当前"
		}
		return profile.Name
	})
	testMain := fluidui.Computed2(s.testRes, s.testing, func(m map[string]ProfileTestResult, t map[string]bool) string {
		if t[profile.Name] {
			return "测速中…"
		}
		r, ok := m[profile.Name]
		if !ok {
			return "—"
		}
		if r.LatencyMs >= 0 {
			return fmt.Sprintf("%d ms", r.LatencyMs)
		}
		return "超时"
	})
	testSub := fluidui.Computed2(s.testRes, s.testing, func(m map[string]ProfileTestResult, t map[string]bool) string {
		if t[profile.Name] {
			return ""
		}
		r, ok := m[profile.Name]
		if !ok {
			return ""
		}
		if r.Error != "" {
			return r.Error
		}
		if r.SpeedTested {
			return fmt.Sprintf("↓ %.1f Mbps", r.DownloadMbps)
		}
		return ""
	})

	nameCol := fluidui.FlexColumn(
		fluidui.Text("").BindText(nameText).FontSize(12).Weight(600).Truncate(),
		fluidui.Text(profile.Modified).FontSize(10).Muted().Truncate(),
	).Gap(1).Width(fluidui.Px(130)).NoShrink()
	connCol := fluidui.FlexColumn(
		fluidui.Text(profile.Endpoint).FontSize(12).Truncate(),
		fluidui.Text(profile.Address).FontSize(11).Muted().Truncate(),
	).Gap(1).Grow(1)
	testCol := fluidui.FlexColumn(
		fluidui.Text("").BindText(testMain).FontSize(12).Truncate(),
		fluidui.Text("").BindText(testSub).FontSize(10).Muted().Truncate(),
	).Gap(1).Width(fluidui.Px(105)).NoShrink()

	iconButton := func(label string, icon lucide.Icon) fluidui.Element {
		return fluidui.NewButton(label, fluidui.ButtonProps{
			Variant:  fluidui.Outline,
			IconOnly: true,
			Icons:    fluidui.IconSlots{Leading: icon},
		}).Size(28, 28).NoShrink()
	}

	actions := fluidui.FlexRow(
		iconButton("切换", lucide.ArrowRightLeft).
			BindEnabled(fluidui.Computed(s.status, func(st Status) bool { return st.Profile != profile.Name })).
			Do(func() error {
				if err := s.svc.SelectProfile(profile.Name); err != nil {
					return err
				}
				s.refreshProfiles()
				s.toast("已切换到 " + profile.Name)
				return nil
			}),
		iconButton("测速", lucide.Activity).
			BindEnabled(fluidui.Computed(s.testing, func(t map[string]bool) bool { return !t[profile.Name] })).
			Do(func() error {
				go s.testOne(profile.Name)
				return nil
			}),
		iconButton("重命名", lucide.Pencil).OnClick(func() {
			s.renaming.Set(profile.Name)
			s.renameValue.Set(profile.Name)
		}),
		iconButton("复制", lucide.Copy).Do(func() error {
			dst := profile.Name + "-copy"
			for i := 2; hasProfile(s.profiles.Get(), dst); i++ {
				dst = fmt.Sprintf("%s-copy%d", profile.Name, i)
			}
			if err := s.svc.DuplicateProfile(profile.Name, dst); err != nil {
				return err
			}
			s.refreshProfiles()
			s.toast("已复制为 " + dst)
			return nil
		}),
		iconButton("编辑", lucide.SquarePen).Do(func() error {
			return s.openEditor(profile.Name)
		}),
		iconButton("导出", lucide.Download).Do(func() error {
			dlg := s.app.Dialog.SaveFile()
			dlg.SetOptions(&application.SaveFileDialogOptions{
				Title:    "导出配置文件",
				Filename: profile.Name + ".conf",
				Filters:  []application.FileFilter{{DisplayName: "AmneziaWG 配置 (*.conf)", Pattern: "*.conf"}},
			})
			path, err := dlg.PromptForSingleSelection()
			if err != nil {
				return err
			}
			if path == "" {
				return nil
			}
			if err := s.svc.ExportConfigFile(profile.Name, path); err != nil {
				return err
			}
			s.toast("已导出：" + path)
			return nil
		}),
		iconButton("删除", lucide.Trash).
			BindEnabled(fluidui.Computed(s.status, func(st Status) bool {
				return !(st.Profile == profile.Name && st.Connected)
			})).
			Do(func() error {
				if err := s.svc.DeleteProfile(profile.Name); err != nil {
					return err
				}
				s.refreshProfiles()
				s.toast("已删除")
				return nil
			}),
	).Gap(4).NoShrink()

	return fluidui.FlexRow(nameCol, connCol, testCol, actions).Gap(8).Align(fluidui.AlignCenter).Fluid()
}

func hasProfile(list []ProfileInfo, name string) bool {
	for _, p := range list {
		if p.Name == name {
			return true
		}
	}
	return false
}

func uiTitle(text string) fluidui.Element {
	return fluidui.Text(text).FontSize(17).Weight(700)
}

func uiHint(text string) fluidui.Element {
	return fluidui.Text(text).FontSize(12).Muted()
}

func uiPanel(children ...fluidui.Element) fluidui.Element {
	return fluidui.FlexColumn(children...).
		Padding(16).Gap(10).Radius(12).
		Background(fluidui.Solid(fluidui.ColorCard)).
		Border(1, fluidui.Solid(fluidui.ColorBorder)).
		Shadow(fluidui.Elevation(1)...)
}

func scrollAreaFill(id string, content fluidui.Element) fluidui.Element {
	return fluidui.FlexColumn(
		fluidui.NewScrollArea(fluidui.ScrollAreaProps{}, content).
			ID(id + "-scroll").Fluid().Grow(1).MinHeight(fluidui.Px(0)),
	).Fill()
}

// memLabel formats a working-set byte count for the process list.
func memLabel(n uint64) string {
	if n == 0 {
		return "—"
	}
	return fmtBytes(int64(n))
}

func fmtBytes(n int64) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%d B", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.1f KB", float64(n)/1024)
	case n < 1024*1024*1024:
		return fmt.Sprintf("%.1f MB", float64(n)/(1024*1024))
	default:
		return fmt.Sprintf("%.2f GB", float64(n)/(1024*1024*1024))
	}
}

func fmtUptime(sec int64) string {
	h := sec / 3600
	m := (sec % 3600) / 60
	s := sec % 60
	if h > 0 {
		return fmt.Sprintf("%dh %dm %ds", h, m, s)
	}
	return fmt.Sprintf("%dm %ds", m, s)
}

func fmtSpeed(bps int64) string {
	switch {
	case bps < 1024:
		return fmt.Sprintf("%d B/s", bps)
	case bps < 1024*1024:
		return fmt.Sprintf("%.1f KB/s", float64(bps)/1024)
	default:
		return fmt.Sprintf("%.2f MB/s", float64(bps)/(1024*1024))
	}
}

func procLabel(path string) string {
	if path == "" {
		return "未知进程"
	}
	parts := strings.FieldsFunc(path, func(r rune) bool { return r == '\\' || r == '/' })
	if len(parts) == 0 {
		return path
	}
	return parts[len(parts)-1]
}

func dash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func policyMatches(a, b router.Policy) bool {
	return a.DefaultVPN == b.DefaultVPN &&
		a.ProcessMode == b.ProcessMode &&
		a.CountryMode == b.CountryMode &&
		a.ProcessFirst == b.ProcessFirst &&
		a.BypassLAN == b.BypassLAN &&
		sameStrList(a.ProcessRules, b.ProcessRules, true) &&
		sameStrList(a.CountryRules, b.CountryRules, true)
}

func sameStrList(a, b []string, lower bool) bool {
	norm := func(list []string) []string {
		out := make([]string, len(list))
		for i, s := range list {
			if lower {
				s = strings.ToLower(s)
			}
			out[i] = s
		}
		sort.Strings(out)
		return out
	}
	na, nb := norm(a), norm(b)
	if len(na) != len(nb) {
		return false
	}
	for i := range na {
		if na[i] != nb[i] {
			return false
		}
	}
	return true
}

func ruleEqual(a, b string, lower bool) bool {
	if lower {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func hasRule(rules []string, v string, lower bool) bool {
	for _, r := range rules {
		if ruleEqual(r, v, lower) {
			return true
		}
	}
	return false
}

func toggleRule(rules []string, v string, lower bool) []string {
	out := make([]string, 0, len(rules)+1)
	removed := false
	for _, r := range rules {
		if !removed && ruleEqual(r, v, lower) {
			removed = true
			continue
		}
		out = append(out, r)
	}
	if !removed {
		out = append(out, v)
	}
	return out
}

func toggleProcessRule(rules []string, path, name string) []string {
	out := make([]string, 0, len(rules)+1)
	removed := false
	for _, r := range rules {
		if !removed && (strings.EqualFold(r, path) || (name != "" && strings.EqualFold(r, name))) {
			removed = true
			continue
		}
		out = append(out, r)
	}
	if !removed {
		out = append(out, path)
	}
	return out
}

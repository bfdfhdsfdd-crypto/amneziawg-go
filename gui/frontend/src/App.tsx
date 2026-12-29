import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Dialogs, Events } from '@wailsio/runtime'
import * as AppEvents from '../bindings/events'
import * as Svc from '../bindings/github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/appservice'
import { RuleMode, type Policy } from '../bindings/github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/internal/router/models'
import type { Country } from '../bindings/github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/internal/geoip/models'
import type { LogEntry, PresetInfo, ProcessInfo, ProfileInfo, ProfileTestResult, Status } from '../bindings/github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/models'

type Tab = 'overview' | 'process' | 'country' | 'config'
type SortKey = 'name' | 'address' | 'endpoint' | 'latency'

const emptyStatus: Status = {
  connected: false, admin: false, interface: '', tunnelIP: '', endpoints: [],
  profile: '', policy: { defaultVPN: true, processMode: RuleMode.ModeOff, processRules: [],
    countryMode: RuleMode.ModeOff, countryRules: [], processFirst: true, bypassLAN: true },
  stats: { vpnPackets: 0, vpnBytes: 0, directPackets: 0, directBytes: 0,
    dropped: 0, activeNAT: 0, ownerEntries: 0, geoHit: 0, geoMiss: 0 },
  uptime: 0, lastError: '',
  interfaceIndex: 0, interfaceMetric: 0, physicalName: '', physicalIP: '', physicalGateway: '',
  physicalMetric: 0, defaultRouteOK: false, defaultRouteEffective: 0,
  handshakeSec: 0, handshakeAge: -1, latencyMs: -1, rxBytes: 0, txBytes: 0, decisions: [],
}

function sameStrList(a: string[] | undefined | null, b: string[] | undefined | null, lower = false): boolean {
  const norm = (arr?: string[] | null) => (arr ?? []).map((s) => (lower ? s.toLowerCase() : s)).sort()
  const sa = norm(a)
  const sb = norm(b)
  return sa.length === sb.length && sa.every((v, i) => v === sb[i])
}

function policyMatches(a: Policy, b: Policy): boolean {
  return (
    a.defaultVPN === b.defaultVPN &&
    a.processMode === b.processMode &&
    a.countryMode === b.countryMode &&
    a.processFirst === b.processFirst &&
    a.bypassLAN === b.bypassLAN &&
    sameStrList(a.processRules, b.processRules, true) &&
    sameStrList(a.countryRules, b.countryRules, true)
  )
}

function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  if (n < 1024 ** 3) return `${(n / 1024 ** 2).toFixed(1)} MB`
  return `${(n / 1024 ** 3).toFixed(2)} GB`
}

function fmtUptime(sec: number): string {
  const h = Math.floor(sec / 3600)
  const m = Math.floor((sec % 3600) / 60)
  const s = sec % 60
  return `${h > 0 ? h + 'h ' : ''}${m}m ${s}s`
}

function fmtSpeed(n: number): string {
  if (n < 1024) return `${n} B/s`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB/s`
  return `${(n / 1024 ** 2).toFixed(2)} MB/s`
}

function baseName(p: string): string {
  if (!p) return ''
  const parts = p.split(/[\\/]/)
  return parts[parts.length - 1] || p
}

export default function App() {
  const [tab, setTab] = useState<Tab>('overview')
  const [status, setStatus] = useState<Status>(emptyStatus)
  const [policy, setPolicy] = useState<Policy>(emptyStatus.policy)
  const [countries, setCountries] = useState<Country[]>([])
  const [presets, setPresets] = useState<PresetInfo[]>([])
  const [presetPolicies, setPresetPolicies] = useState<Record<string, Policy>>({})
  const [profiles, setProfiles] = useState<ProfileInfo[]>([])
  const [processes, setProcesses] = useState<ProcessInfo[]>([])
  const [logs, setLogs] = useState<LogEntry[]>([])
  const [busy, setBusy] = useState(false)
  const [maximized, setMaximized] = useState(false)
  const [toast, setToast] = useState<{ text: string; err: boolean } | null>(null)
  const [procQuery, setProcQuery] = useState('')
  const [countryQuery, setCountryQuery] = useState('')
  const [ipQuery, setIpQuery] = useState('')
  const [ipResult, setIpResult] = useState('')
  const [newProfileName, setNewProfileName] = useState('')
  const [newProfileText, setNewProfileText] = useState('')
  const [editingProfile, setEditingProfile] = useState('')
  const [renaming, setRenaming] = useState('')
  const [renameValue, setRenameValue] = useState('')
  const [rate, setRate] = useState({ rx: 0, tx: 0 })
  const [testRes, setTestRes] = useState<Record<string, ProfileTestResult>>({})
  const [testing, setTesting] = useState<Record<string, boolean>>({})
  const [sortKey, setSortKey] = useState<SortKey>('name')
  const [sortAsc, setSortAsc] = useState(true)
  const rateRef = useRef<{ t: number; rx: number; tx: number } | null>(null)

  useEffect(() => {
    const now = Date.now()
    const prev = rateRef.current
    if (status.connected && prev && now > prev.t) {
      const dt = Math.max(0.2, (now - prev.t) / 1000)
      setRate({
        rx: Math.max(0, Math.round((status.rxBytes - prev.rx) / dt)),
        tx: Math.max(0, Math.round((status.txBytes - prev.tx) / dt)),
      })
    } else if (!status.connected) {
      rateRef.current = null
      setRate({ rx: 0, tx: 0 })
    }
    rateRef.current = status.connected ? { t: now, rx: status.rxBytes, tx: status.txBytes } : null
  }, [status])

  const notify = useCallback((text: string, err = false) => {
    setToast({ text, err })
    setTimeout(() => setToast(null), 4000)
  }, [])

  const run = useCallback(async (fn: () => Promise<void>, okMsg?: string) => {
    setBusy(true)
    try {
      await fn()
      if (okMsg) notify(okMsg)
    } catch (e: any) {
      notify(String(e?.message ?? e), true)
    } finally {
      setBusy(false)
    }
  }, [notify])

  const refreshProfiles = useCallback(async () => {
    setProfiles((await Svc.ListProfiles()) ?? [])
  }, [])

  useEffect(() => {
    Promise.all([
      Svc.Status(), Svc.GetCountries(), Svc.GetPresets(), Svc.ListProfiles(), Svc.GetLogs(),
      Svc.WindowIsMaximized(), Svc.GetTestResults(),
    ]).then(([st, cs, ps, pr, lg, max, tr]) => {
      if (st) { setStatus(st); setPolicy(st.policy) }
      setCountries(cs ?? [])
      setPresets(ps ?? [])
      setProfiles(pr ?? [])
      setLogs(lg ?? [])
      setMaximized(Boolean(max))
      setTestRes((tr ?? {}) as Record<string, ProfileTestResult>)
    }).catch((e) => notify(String(e), true))

    const offStatus = Events.On(AppEvents.Status, (ev: any) => {
      setStatus(ev.data as Status)
    })
    const offLog = Events.On(AppEvents.Log, (ev: any) => {
      const entry = ev.data as LogEntry
      setLogs((prev) => [...prev.slice(-299), entry])
    })
    const offMax = Events.On(AppEvents.WindowMaximized, (ev: any) => {
      setMaximized(Boolean(ev.data))
    })
    return () => { offStatus(); offLog(); offMax() }
  }, [notify])

  useEffect(() => {
    const timer = setInterval(() => {
      Svc.WindowIsMaximized().then((m) => setMaximized(Boolean(m))).catch(() => {})
    }, 500)
    Svc.GetPresetPolicies().then((m) => setPresetPolicies((m ?? {}) as Record<string, Policy>)).catch(() => {})
    return () => clearInterval(timer)
  }, [])

  const activePresetId = useMemo(() => {
    for (const [id, p] of Object.entries(presetPolicies)) {
      if (p && policyMatches(policy, p)) return id
    }
    return ''
  }, [policy, presetPolicies])

  const activePresetName = useMemo(
    () => presets.find((p) => p.id === activePresetId)?.name ?? '自定义策略',
    [activePresetId, presets],
  )

  const overviewLogRef = useRef<HTMLDivElement>(null)
  const configLogRef = useRef<HTMLDivElement>(null)
  useEffect(() => {
    for (const el of [overviewLogRef.current, configLogRef.current]) {
      if (el) el.scrollTop = el.scrollHeight
    }
  }, [logs, tab])

  useEffect(() => {
    if (tab === 'process') {
      Svc.GetProcesses().then((p) => setProcesses(p ?? [])).catch(() => {})
    }
  }, [tab])

  const savePolicy = useCallback((next: Policy, msg?: string) => {
    setPolicy(next)
    return run(async () => { await Svc.SavePolicy(next); if (msg) notify(msg) })
  }, [run, notify])

  const toggleProcess = (rule: string) => {
    const rules = policy.processRules ?? []
    const exists = rules.some((r) => r.toLowerCase() === rule.toLowerCase())
    const nextRules = exists ? rules.filter((r) => r.toLowerCase() !== rule.toLowerCase()) : [...rules, rule]
    savePolicy({ ...policy, processRules: nextRules })
  }

  const toggleCountry = (code: string) => {
    const rules = policy.countryRules ?? []
    const exists = rules.includes(code)
    const nextRules = exists ? rules.filter((r) => r !== code) : [...rules, code]
    savePolicy({ ...policy, countryRules: nextRules })
  }

  const importConfigFiles = () => run(async () => {
    const chosen = await Dialogs.OpenFile({
      Title: '选择 AmneziaWG 配置文件',
      CanChooseFiles: true,
      AllowsMultipleSelection: true,
      Filters: [{ DisplayName: 'AmneziaWG 配置 (*.conf)', Pattern: '*.conf' }],
    })
    const paths = Array.isArray(chosen) ? chosen : chosen ? [chosen] : []
    if (paths.length === 0) return
    const imported: string[] = []
    for (const p of paths) {
      const name = await Svc.ImportConfigFromFile(p)
      imported.push(name)
    }
    await refreshProfiles()
    notify(`已导入配置：${imported.join('、')}`)
  })

  const exportConfigFile = (name: string) => run(async () => {
    const path = await Dialogs.SaveFile({
      Title: '导出配置文件',
      Filename: `${name}.conf`,
      Filters: [{ DisplayName: 'AmneziaWG 配置 (*.conf)', Pattern: '*.conf' }],
    })
    if (!path) return
    await Svc.ExportConfigFile(name, path)
    notify(`已导出：${path}`)
  })

  const loadProfileForEdit = (name: string) => run(async () => {
    const content = await Svc.GetProfileContent(name)
    setEditingProfile(name)
    setNewProfileName(name)
    setNewProfileText(content)
  })

  const duplicateProfile = (name: string) => run(async () => {
    let dst = `${name}-copy`
    let i = 2
    while (profiles.some((p) => p.name === dst)) dst = `${name}-copy${i++}`
    await Svc.DuplicateProfile(name, dst)
    await refreshProfiles()
    notify(`已复制为 ${dst}`)
  })

  const sortBy = useCallback((k: SortKey) => {
    if (sortKey === k) {
      setSortAsc((a) => !a)
    } else {
      setSortKey(k)
      setSortAsc(true)
    }
  }, [sortKey])

  const sortedProfiles = useMemo(() => {
    const list = [...profiles]
    if (sortKey === 'latency') {
      list.sort((a, b) => {
        const ra = testRes[a.name]
        const rb = testRes[b.name]
        const la = ra && ra.latencyMs >= 0 ? ra.latencyMs : Infinity
        const lb = rb && rb.latencyMs >= 0 ? rb.latencyMs : Infinity
        if (la === lb) return a.name.localeCompare(b.name)
        if (la === Infinity) return 1
        if (lb === Infinity) return -1
        return sortAsc ? la - lb : lb - la
      })
      return list
    }
    const val = (p: ProfileInfo) => {
      if (sortKey === 'address') return (p.address || '').toLowerCase()
      if (sortKey === 'endpoint') return (p.endpoint || '').toLowerCase()
      return (p.name || '').toLowerCase()
    }
    list.sort((a, b) => {
      const c = val(a).localeCompare(val(b))
      return sortAsc ? c : -c
    })
    return list
  }, [profiles, sortKey, sortAsc, testRes])

  const testProfile = useCallback(async (name: string) => {
    setTesting((t) => ({ ...t, [name]: true }))
    try {
      const r = await Svc.TestProfile(name)
      setTestRes((m) => ({ ...m, [name]: r }))
    } catch (e: any) {
      setTestRes((m) => ({ ...m, [name]: { latencyMs: -1, downloadMbps: 0, speedTested: false, error: String(e?.message ?? e), testedAt: Date.now() } }))
    } finally {
      setTesting((t) => {
        const n = { ...t }
        delete n[name]
        return n
      })
    }
  }, [])

  const testAllProfiles = useCallback(async () => {
    const queue = profiles.map((p) => p.name)
    const workers = Array.from({ length: Math.min(4, queue.length) }, async () => {
      for (;;) {
        const name = queue.shift()
        if (!name) return
        await testProfile(name)
      }
    })
    await Promise.all(workers)
  }, [profiles, testProfile])

  const commitRename = (oldName: string) => run(async () => {
    await Svc.RenameProfile(oldName, renameValue)
    await refreshProfiles()
    setRenaming('')
  }, '已重命名')

  const startNewProfile = () => {
    setEditingProfile('')
    setNewProfileName('')
    setNewProfileText('[Interface]\nPrivateKey = \nAddress = 10.8.0.2/32\nDNS = 1.1.1.1\nJc = 4\n\n[Peer]\nPublicKey = \nEndpoint = \nAllowedIPs = 0.0.0.0/0\n')
    notify('已填入配置模板，请补全密钥与端点后保存')
  }

  const filteredProcesses = useMemo(() => {
    const q = procQuery.trim().toLowerCase()
    if (!q) return processes.slice(0, 120)
    return processes.filter((p) =>
      p.name.toLowerCase().includes(q) || p.path.toLowerCase().includes(q)
    ).slice(0, 120)
  }, [processes, procQuery])

  const filteredCountries = useMemo(() => {
    const q = countryQuery.trim().toLowerCase()
    if (!q) return countries
    return countries.filter((c) =>
      c.code.toLowerCase().includes(q) || c.name.toLowerCase().includes(q) || (c.en ?? '').toLowerCase().includes(q)
    )
  }, [countries, countryQuery])

  const selectedCountryNames = useMemo(() => {
    const m = new Map(countries.map((c) => [c.code, c.name]))
    return (policy.countryRules ?? []).map((c) => `${m.get(c) ?? c} (${c})`)
  }, [countries, policy.countryRules])

  return (
    <div className="app">
      <div className="titlebar" onDoubleClick={() => { Svc.WindowToggleMaximize() }}>
        <div className="titlebar-left">
          <img className="titlebar-icon" src="/icon.png" alt="" />
          <span className="titlebar-text">AmneziaWG Split</span>
          <span className="titlebar-sub">— 进程 · 国家分流</span>
        </div>
        <div className="window-controls" onDoubleClick={(e) => e.stopPropagation()}>
          <button className="win-btn" title="最小化" aria-label="最小化" onClick={() => Svc.WindowMinimize()}>
            <svg viewBox="0 0 12 12" width="12" height="12"><path d="M2 6h8" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round" fill="none" /></svg>
          </button>
          <button className="win-btn" title={maximized ? '还原' : '最大化'} aria-label={maximized ? '还原' : '最大化'} onClick={() => Svc.WindowToggleMaximize()}>
            {maximized ? (
              <svg viewBox="0 0 12 12" width="12" height="12" fill="none" stroke="currentColor" strokeWidth="1.1">
                <rect x="3.5" y="0.8" width="7.2" height="7.2" rx="0.6" />
                <path d="M0.8 3.5h7.2v7.2H0.8z" fill="#0c1018" />
                <path d="M0.8 3.5h7.2v7.2H0.8z" />
              </svg>
            ) : (
              <svg viewBox="0 0 12 12" width="12" height="12" fill="none" stroke="currentColor" strokeWidth="1.2">
                <rect x="1.2" y="1.2" width="9.6" height="9.6" rx="0.6" />
              </svg>
            )}
          </button>
          <button className="win-btn win-close" title="关闭" aria-label="关闭" onClick={() => Svc.WindowClose()}>
            <svg viewBox="0 0 12 12" width="12" height="12"><path d="M2.5 2.5l7 7M9.5 2.5l-7 7" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round" fill="none" /></svg>
          </button>
        </div>
      </div>

      <div className="workspace">
        <aside className="sidebar">
          <div className="brand">
            <img className="logo" src="/icon.png" alt="" />
            <div>
              <div className="brand-title">AmneziaWG Split</div>
              <div className="brand-sub">进程 · 国家分流</div>
            </div>
          </div>
          <div className="sidebar-conn">
            <div className="sidebar-label">当前配置</div>
                <select
                  className="select profile-select mono"
                  aria-label="切换配置"
                  title="切换配置（连接状态下自动重连）"
                  value={status.profile}
                  disabled={busy || profiles.length === 0}
                  onChange={(e) => {
                    const name = e.target.value
                    if (!name) return
                    run(async () => {
                      await Svc.SelectProfile(name)
                      await refreshProfiles()
                    }, `已切换到 ${name}`)
                  }}
                >
                  {!status.profile && <option value="">未选择配置</option>}
                  {profiles.map((p) => (
                    <option key={p.name} value={p.name}>{p.name}</option>
                  ))}
                </select>
                <button
                  className={`btn sidebar-connect ${status.connected ? 'btn-danger' : 'btn-primary'}`}
                  disabled={busy || (!status.connected && !status.profile)}
                  onClick={() => {
                    if (!status.connected) setTab('overview')
                    run(async () => {
                      if (status.connected) await Svc.Disconnect()
                      else await Svc.Connect()
                    }, status.connected ? '已断开' : '隧道已启动')
                  }}
                >
                  {status.connected ? '断开连接' : '连接 VPN'}
                </button>
          </div>
          <nav>
            {([
              ['overview', '概览', '◈'],
              ['process', '进程分流', '▤'],
              ['country', '国家分流', '◎'],
              ['config', '配置 / 日志', '⚙'],
            ] as [Tab, string, string][]).map(([id, label, icon]) => (
              <button key={id} className={`nav-item ${tab === id ? 'active' : ''}`} onClick={() => setTab(id)}>
                <span className="nav-icon">{icon}</span>{label}
              </button>
            ))}
          </nav>
          <div className="sidebar-foot">
            <div className={`badge ${status.admin ? 'ok' : 'warn'}`}>
              {status.admin ? '● 管理员权限' : '▲ 非管理员（无法启动隧道）'}
            </div>
            {!status.admin && (
              <button className="btn btn-admin" onClick={() => run(async () => {
                await Svc.RestartAsAdmin()
              }, '正在以管理员权限重启…')}>以管理员身份重启</button>
            )}
            <div className="version">Wails v3 · amneziawg-go v3</div>
          </div>
        </aside>

        <main className="main">
          <header className="topbar">
            <div className="topbar-left">
              <span className={`status-dot ${status.connected ? 'on' : ''}`} />
              <span className="status-text">{status.connected ? '已连接' : '未连接'}</span>
              {status.connected && (
                <span className="mono muted">
                  {status.interface} · {status.tunnelIP} · {fmtUptime(status.uptime)}
                  {status.handshakeAge >= 0 ? ` · 握手 ${status.handshakeAge}s 前` : ' · 等待握手'}
                  {status.defaultRouteOK ? '' : ' · ⚠ 默认路由未接管'}
                </span>
              )}
            </div>
          </header>

          <div className={`content ${tab === 'overview' ? 'content-overview' : ''}`}>
            {tab === 'overview' && (
              <>
                {status.connected && !status.defaultRouteOK && (
                  <div className="error-banner">
                    <strong>默认路由未接管：</strong>系统默认路由仍未指向隧道网卡（当前有效 Metric {status.defaultRouteEffective || '—'}），代理不会生效。请断开后重新连接；若仍失败，请检查是否有其他 VPN 或路由策略覆盖了默认路由。
                  </div>
                )}

                <div className="section-title">运行状态</div>
                <div className="status-panel">
                  <div className="status-main">
                    <span className={`status-dot lg ${status.connected ? 'on' : ''}`} />
                    <div className="status-texts">
                      <div className="status-title">{status.connected ? '已连接' : '未连接'}</div>
                      <div className="status-sub mono">
                        {status.connected
                          ? `${status.interface} · ${status.tunnelIP} · ${fmtUptime(status.uptime)}`
                          : '点击左侧「连接 VPN」启动隧道'}
                      </div>
                    </div>
                    <div className="status-mini">
                      <div><span>下行</span><strong>{fmtSpeed(rate.rx)}</strong></div>
                      <div><span>上行</span><strong>{fmtSpeed(rate.tx)}</strong></div>
                      <div><span>延迟</span><strong className={status.connected && status.latencyMs >= 0 ? 'ok-text' : ''}>{!status.connected ? '—' : status.latencyMs < 0 ? '超时' : `${status.latencyMs} ms`}</strong></div>
                      <div><span>握手</span><strong>{!status.connected ? '—' : status.handshakeAge < 0 ? '等待中' : status.handshakeAge <= 3 ? '刚刚' : `${status.handshakeAge}s 前`}</strong></div>
                      <div><span>路由</span><strong className={status.connected && !status.defaultRouteOK ? 'warn-text' : ''}>{!status.connected ? '—' : status.defaultRouteOK ? '已接管' : '未接管'}</strong></div>
                    </div>
                  </div>
                  <div className="status-foot">
                    <span>VPN <strong>{fmtBytes(status.stats.vpnBytes)}</strong> · {status.stats.vpnPackets} 包</span>
                    <span>直连 <strong>{fmtBytes(status.stats.directBytes)}</strong> · {status.stats.directPackets} 包</span>
                    <span>NAT 会话 <strong>{status.stats.activeNAT}</strong></span>
                    <span>物理出口 <strong>{status.physicalName || '—'}</strong></span>
                  </div>
                </div>

                <div className="section-head">
                  <span className="section-title">分流预设</span>
                  <span className="preset-current">当前：<strong>{activePresetName}</strong></span>
                </div>
                <div className="preset-grid">
                  {presets.map((p) => {
                    const active = activePresetId === p.id
                    return (
                      <button
                        key={p.id}
                        className={`preset ${active ? 'active' : ''}`}
                        aria-pressed={active}
                        title={`${p.name} — ${p.description}`}
                        onClick={() => run(async () => {
                          const next = await Svc.ApplyPreset(p.id)
                          setPolicy(next)
                          notify(`已应用：${p.name}`)
                        })}
                      >
                        <div className="preset-top">
                          <span className="preset-name">{p.name}</span>
                          {active && <span className="preset-badge">✓ 当前</span>}
                        </div>
                        <div className="preset-desc">{p.description}</div>
                      </button>
                    )
                  })}
                </div>

                <div className="section-head">
                  <span className="section-title">最近分流决策</span>
                  <span className="muted" style={{ fontSize: 11 }}>最新 12 条</span>
                </div>
                <div className="panel decision-panel overview-grow">
                  {(status.decisions ?? []).length === 0 && (
                    <div className="muted">暂无分流记录。访问网页或运行联网程序后，这里会显示目标 IP、进程、国家与走向。</div>
                  )}
                  <div className="decision-list">
                    {[...(status.decisions ?? [])].slice(-12).reverse().map((d, i) => (
                      <div className="decision-row" key={`${d.time}-${d.dest}-${i}`}>
                        <span className="mono dec-time">{d.time}</span>
                        <span className={`dec-tag ${d.vpn ? 'vpn' : 'direct'}`}>{d.vpn ? 'VPN' : '直连'}</span>
                        <span className="mono dec-dest">{d.dest}</span>
                        <span className="mono dec-cc">{d.country || '--'}</span>
                        <span className="mono dec-proc" title={d.process}>{baseName(d.process) || '未知进程'}</span>
                        <span className="mono muted dec-size">{fmtBytes(d.bytes)}</span>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="section-head">
                  <span className="section-title">连接日志</span>
                  <div className="row" style={{ margin: 0 }}>
                    <span className={`log-state ${status.connected ? 'on' : ''}`}>{status.connected ? '隧道运行中' : '未连接'}</span>
                    <button className="btn btn-sm" onClick={() => run(async () => { await Svc.ClearLogs(); setLogs([]) })}>清空</button>
                  </div>
                </div>
                {status.lastError && !status.connected && (
                  <div className="error-banner">
                    <strong>连接失败：</strong>{status.lastError}
                  </div>
                )}
                <div className="logbox logbox-overview" ref={overviewLogRef}>
                  {logs.length === 0 && <div className="muted">暂无日志，点击右上角「连接 VPN」查看启动与握手日志</div>}
                  {logs.map((l, i) => (
                    <div key={i} className={`log-line ${l.level}`}>
                      <span className="mono log-time">{l.time}</span>
                      <span className="log-level">{l.level.toUpperCase()}</span>
                      <span className="log-msg">{l.message}</span>
                    </div>
                  ))}
                </div>
              </>
            )}

            {tab === 'process' && (
              <>
                <div className="section-title">进程分流规则</div>
                <div className="toolbar">
                  <label>模式</label>
                  <select className="select" value={policy.processMode} onChange={(e) => savePolicy({ ...policy, processMode: e.target.value as RuleMode })}>
                    <option value={RuleMode.ModeOff}>关闭</option>
                    <option value={RuleMode.ModeInclude}>仅名单内进程走 VPN（白名单）</option>
                    <option value={RuleMode.ModeExclude}>名单内进程直连（黑名单）</option>
                  </select>
                  <label className="check"><input type="checkbox" checked={policy.processFirst} onChange={(e) => savePolicy({ ...policy, processFirst: e.target.checked })} /> 进程优先于国家</label>
                  <label className="check"><input type="checkbox" checked={policy.bypassLAN} onChange={(e) => savePolicy({ ...policy, bypassLAN: e.target.checked })} /> 局域网直连</label>
                </div>
                <div className="hint">支持完整可执行文件路径、进程名（如 chrome.exe）或以 \ 结尾的目录。规则即时生效，无需重连；已建立的连接需重新发起。</div>

                <div className="panel">
                  <div className="panel-head">已选规则 ({(policy.processRules ?? []).length})</div>
                  <div className="chips">
                    {(policy.processRules ?? []).length === 0 && <span className="muted">尚未添加进程规则</span>}
                    {(policy.processRules ?? []).map((r) => (
                      <span className="chip" key={r}>{r}<button onClick={() => toggleProcess(r)}>×</button></span>
                    ))}
                  </div>
                  <div className="row">
                    <input className="input" placeholder="手动添加进程路径或进程名，如 chrome.exe" id="manual-proc" />
                    <button className="btn" onClick={() => {
                      const el = document.getElementById('manual-proc') as HTMLInputElement
                      const v = el.value.trim()
                      if (v) { toggleProcess(v); el.value = '' }
                    }}>添加</button>
                    <button className="btn" onClick={() => savePolicy({ ...policy, processRules: [] })}>清空</button>
                  </div>
                </div>

                <div className="panel">
                  <div className="panel-head">运行中进程</div>
                  <div className="row">
                    <input className="input" placeholder="搜索进程名或路径…" value={procQuery} onChange={(e) => setProcQuery(e.target.value)} />
                    <button className="btn" onClick={() => Svc.GetProcesses().then((p) => setProcesses(p ?? []))}>刷新</button>
                  </div>
                  <div className="list">
                    {filteredProcesses.map((p) => {
                      const checked = (policy.processRules ?? []).some((r) => r.toLowerCase() === p.path.toLowerCase() || r.toLowerCase() === p.name.toLowerCase())
                      return (
                        <label className="list-row" key={`${p.pid}-${p.path}`}>
                          <input type="checkbox" checked={checked} onChange={() => toggleProcess(p.path)} />
                          <span className="mono proc-name">{p.name}</span>
                          <span className="mono muted path">{p.path}</span>
                        </label>
                      )
                    })}
                  </div>
                </div>
              </>
            )}

            {tab === 'country' && (
              <>
                <div className="section-title">国家 / 地区分流（离线 GeoIP 库）</div>
                <div className="toolbar">
                  <label>模式</label>
                  <select className="select" value={policy.countryMode} onChange={(e) => savePolicy({ ...policy, countryMode: e.target.value as RuleMode })}>
                    <option value={RuleMode.ModeOff}>关闭</option>
                    <option value={RuleMode.ModeInclude}>仅名单内国家/地区走 VPN</option>
                    <option value={RuleMode.ModeExclude}>名单内国家/地区直连</option>
                  </select>
                  <label className="check"><input type="checkbox" checked={policy.processFirst} onChange={(e) => savePolicy({ ...policy, processFirst: e.target.checked })} /> 进程优先</label>
                  <button className="btn" onClick={() => savePolicy({ ...policy, countryMode: RuleMode.ModeExclude, countryRules: ['CN', 'HK', 'MO', 'TW'] })}>国内直连预设</button>
                  <button className="btn" onClick={() => savePolicy({ ...policy, countryRules: [] })}>清空名单</button>
                </div>
                <div className="hint">按目标 IP 所属国家/地区分流，规则即时生效。可叠加进程规则实现「指定进程 + 指定国家」组合分流。</div>

                <div className="panel">
                  <div className="panel-head">已选国家 / 地区 ({selectedCountryNames.length})</div>
                  <div className="chips">
                    {selectedCountryNames.length === 0 && <span className="muted">尚未选择国家/地区</span>}
                    {selectedCountryNames.map((label, i) => (
                      <span className="chip" key={policy.countryRules?.[i]}>{label}<button onClick={() => toggleCountry(policy.countryRules![i])}>×</button></span>
                    ))}
                  </div>
                </div>

                <div className="panel">
                  <div className="row">
                    <input className="input" placeholder="搜索国家/地区名称或 ISO 代码…" value={countryQuery} onChange={(e) => setCountryQuery(e.target.value)} />
                    <button className="btn" onClick={() => savePolicy({ ...policy, countryRules: filteredCountries.map((c) => c.code) })}>全选当前</button>
                  </div>
                  <div className="country-grid">
                    {filteredCountries.map((c) => (
                      <label className={`country-item ${(policy.countryRules ?? []).includes(c.code) ? 'checked' : ''}`} key={c.code}>
                        <input type="checkbox" checked={(policy.countryRules ?? []).includes(c.code)} onChange={() => toggleCountry(c.code)} />
                        <span className="mono code">{c.code}</span>
                        <span className="cname">{c.name}</span>
                      </label>
                    ))}
                  </div>
                </div>

                <div className="section-title">IP 国家查询</div>
                <div className="row" style={{ margin: 0 }}>
                  <input className="input" placeholder="输入 IP，例如 8.8.8.8" value={ipQuery} onChange={(e) => setIpQuery(e.target.value)} />
                  <button className="btn" onClick={() => run(async () => setIpResult(await Svc.GeoIPLookup(ipQuery)))}>查询</button>
                  {ipResult && <span className="mono result">{ipResult}</span>}
                </div>
              </>
            )}

            {tab === 'config' && (
              <>
                <div className="section-title">配置文件</div>
                <div className="panel">
                  <div className="panel-head-row">
                    <div className="panel-head" style={{ margin: 0 }}>已保存配置 ({profiles.length})</div>
                    <div className="row" style={{ margin: 0 }}>
                      <button className="btn btn-primary" disabled={busy} onClick={importConfigFiles}>导入 .conf 文件…</button>
                      <button className="btn" onClick={startNewProfile}>新建配置</button>
                      <button className="btn" disabled={profiles.length === 0} onClick={testAllProfiles}>测速全部</button>
                    </div>
                  </div>
                  <div className="hint" style={{ marginTop: 8 }}>支持多配置保存与即时切换；连接状态下切换会自动重连隧道。当前已连接的配置测速时会同时测下载速度。</div>
                  {profiles.length === 0 && <div className="muted">尚无配置，请导入 AmneziaWG .conf 文件或在下方粘贴配置内容</div>}
                  {profiles.length > 0 && (
                    <div className="profile-table">
                      <div className="pt-head">
                        {([
                          ['name', '配置'],
                          ['address', '地址'],
                          ['endpoint', 'Endpoint'],
                          ['latency', '测速'],
                        ] as [SortKey, string][]).map(([k, label]) => (
                          <button
                            key={k}
                            className={`th-sort ${sortKey === k ? 'active' : ''}`}
                            onClick={() => sortBy(k)}
                            title="点击切换排序"
                          >
                            {label}
                            <span className="sort-arrow">{sortKey === k ? (sortAsc ? '▲' : '▼') : ''}</span>
                          </button>
                        ))}
                        <span style={{ textAlign: 'right' }}>操作</span>
                      </div>
                      {sortedProfiles.map((p) => {
                        const active = status.profile === p.name
                        const res = testRes[p.name]
                        const isTesting = !!testing[p.name]
                        if (renaming === p.name) {
                          return (
                            <div className="pt-row" key={p.name}>
                              <div className="row" style={{ gridColumn: '1 / -1', margin: 0 }}>
                                <input className="input" value={renameValue} onChange={(e) => setRenameValue(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter') commitRename(p.name) }} autoFocus />
                                <button className="btn btn-primary" onClick={() => commitRename(p.name)}>确定</button>
                                <button className="btn" onClick={() => setRenaming('')}>取消</button>
                              </div>
                            </div>
                          )
                        }
                        return (
                          <div className="pt-row" key={p.name}>
                            <div className="pt-cell mono" title={p.name}>
                              <strong>{p.name}</strong>
                              {active && <span className="tag-active">当前</span>}
                              {p.modified && <div className="muted pt-sub">{p.modified}</div>}
                            </div>
                            <div className="pt-cell mono" title={p.address}>{p.address}</div>
                            <div className="pt-cell mono" title={p.endpoint}>{p.endpoint}</div>
                            <div className="pt-cell">
                              {isTesting ? (
                                <span className="muted">测速中…</span>
                              ) : res ? (
                                <span className="test-res">
                                  {res.latencyMs >= 0
                                    ? <span className="ok-text">{res.latencyMs} ms</span>
                                    : <span className="warn-text">超时</span>}
                                  {res.speedTested && <span> · ↓ {res.downloadMbps} Mbps</span>}
                                  {res.error && <div className="muted pt-sub" title={res.error}>{res.error}</div>}
                                </span>
                              ) : (
                                <span className="muted">—</span>
                              )}
                            </div>
                            <div className="pt-actions">
                              <button className="btn btn-primary" disabled={busy || active} onClick={() => run(async () => {
                                await Svc.SelectProfile(p.name); await refreshProfiles()
                              }, `已切换到 ${p.name}`)}>{active ? '使用中' : '切换'}</button>
                              <button className="btn" disabled={isTesting} onClick={() => testProfile(p.name)}>{isTesting ? '…' : '测速'}</button>
                              <button className="btn" onClick={() => { setRenaming(p.name); setRenameValue(p.name) }}>重命名</button>
                              <button className="btn" onClick={() => duplicateProfile(p.name)}>复制</button>
                              <button className="btn" onClick={() => loadProfileForEdit(p.name)}>编辑</button>
                              <button className="btn" onClick={() => exportConfigFile(p.name)}>导出</button>
                              <button className="btn" disabled={active && status.connected} onClick={() => run(async () => {
                                await Svc.DeleteProfile(p.name); await refreshProfiles()
                              }, '已删除')}>删除</button>
                            </div>
                          </div>
                        )
                      })}
                    </div>
                  )}
                </div>

                <div className="panel">
                  <div className="panel-head">{editingProfile ? `编辑配置：${editingProfile}` : '粘贴导入 AmneziaWG 配置'}</div>
                  <div className="row">
                    <input className="input" placeholder="配置名称，如 myserver" value={newProfileName} onChange={(e) => setNewProfileName(e.target.value)} />
                    {editingProfile && <button className="btn" onClick={() => { setEditingProfile(''); setNewProfileName(''); setNewProfileText('') }}>取消编辑</button>}
                  </div>
                  <textarea
                    className="textarea"
                    placeholder={'[Interface]\nPrivateKey = ...\nAddress = 10.8.0.2/32\nJc = 4\n...\n\n[Peer]\nPublicKey = ...\nEndpoint = ...\nAllowedIPs = 0.0.0.0/0'}
                    value={newProfileText}
                    onChange={(e) => setNewProfileText(e.target.value)}
                  />
                  <button className="btn btn-primary" disabled={!newProfileText.trim()} onClick={() => run(async () => {
                    await Svc.ImportConfig(newProfileName.trim() || editingProfile || 'profile', newProfileText)
                    await refreshProfiles()
                    setEditingProfile('')
                    setNewProfileText('')
                  }, '配置已保存并启用')}>保存并启用</button>
                </div>

                <div className="section-head">
                  <span className="section-title">运行日志</span>
                  <button className="btn btn-sm" onClick={() => run(async () => { await Svc.ClearLogs(); setLogs([]) })}>清空</button>
                </div>
                <div className="logbox" ref={configLogRef}>
                  {logs.map((l, i) => (
                    <div key={i} className={`log-line ${l.level}`}>
                      <span className="mono log-time">{l.time}</span>
                      <span className="log-level">{l.level}</span>
                      <span>{l.message}</span>
                    </div>
                  ))}
                </div>
              </>
            )}
          </div>
        </main>
      </div>

      {toast && <div className={`toast ${toast.err ? 'err' : ''}`}>{toast.text}</div>}
    </div>
  )
}

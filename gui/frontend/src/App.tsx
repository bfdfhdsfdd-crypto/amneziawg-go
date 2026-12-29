import { useCallback, useEffect, useMemo, useState } from 'react'
import { Events } from '@wailsio/runtime'
import * as AppEvents from '../bindings/events'
import * as Svc from '../bindings/github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/appservice'
import { RuleMode, type Policy } from '../bindings/github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/internal/router/models'
import type { Country } from '../bindings/github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/internal/geoip/models'
import type { LogEntry, PresetInfo, ProcessInfo, ProfileInfo, Status } from '../bindings/github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/models'

type Tab = 'overview' | 'process' | 'country' | 'config'

const emptyStatus: Status = {
  connected: false, admin: false, interface: '', tunnelIP: '', endpoints: [],
  profile: '', policy: { defaultVPN: true, processMode: RuleMode.ModeOff, processRules: [],
    countryMode: RuleMode.ModeOff, countryRules: [], processFirst: true, bypassLAN: true },
  stats: { vpnPackets: 0, vpnBytes: 0, directPackets: 0, directBytes: 0,
    dropped: 0, activeNAT: 0, ownerEntries: 0, geoHit: 0, geoMiss: 0 },
  uptime: 0,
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

export default function App() {
  const [tab, setTab] = useState<Tab>('overview')
  const [status, setStatus] = useState<Status>(emptyStatus)
  const [policy, setPolicy] = useState<Policy>(emptyStatus.policy)
  const [countries, setCountries] = useState<Country[]>([])
  const [presets, setPresets] = useState<PresetInfo[]>([])
  const [profiles, setProfiles] = useState<ProfileInfo[]>([])
  const [processes, setProcesses] = useState<ProcessInfo[]>([])
  const [logs, setLogs] = useState<LogEntry[]>([])
  const [busy, setBusy] = useState(false)
  const [toast, setToast] = useState<{ text: string; err: boolean } | null>(null)
  const [procQuery, setProcQuery] = useState('')
  const [countryQuery, setCountryQuery] = useState('')
  const [ipQuery, setIpQuery] = useState('')
  const [ipResult, setIpResult] = useState('')
  const [newProfileName, setNewProfileName] = useState('')
  const [newProfileText, setNewProfileText] = useState('')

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
    ]).then(([st, cs, ps, pr, lg]) => {
      if (st) { setStatus(st); setPolicy(st.policy) }
      setCountries(cs ?? [])
      setPresets(ps ?? [])
      setProfiles(pr ?? [])
      setLogs(lg ?? [])
    }).catch((e) => notify(String(e), true))

    const offStatus = Events.On(AppEvents.Status, (ev: any) => {
      setStatus(ev.data as Status)
    })
    const offLog = Events.On(AppEvents.Log, (ev: any) => {
      const entry = ev.data as LogEntry
      setLogs((prev) => [...prev.slice(-299), entry])
    })
    return () => { offStatus(); offLog() }
  }, [notify])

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
      <aside className="sidebar">
        <div className="brand">
          <div className="logo">AWG</div>
          <div>
            <div className="brand-title">AmneziaWG Split</div>
            <div className="brand-sub">进程 · 国家分流</div>
          </div>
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
          <div className="version">Wails v3 · amneziawg-go v3</div>
        </div>
      </aside>

      <main className="main">
        <header className="topbar">
          <div className="topbar-left">
            <span className={`status-dot ${status.connected ? 'on' : ''}`} />
            <span className="status-text">{status.connected ? '已连接' : '未连接'}</span>
            {status.connected && <span className="mono muted">{status.interface} · {status.tunnelIP} · {fmtUptime(status.uptime)}</span>}
          </div>
          <div className="topbar-right">
            {status.profile && <span className="chip-plain mono">{status.profile}</span>}
            <button
              className={`btn ${status.connected ? 'btn-danger' : 'btn-primary'}`}
              disabled={busy || (!status.connected && !status.profile)}
              onClick={() => run(async () => {
                if (status.connected) await Svc.Disconnect()
                else await Svc.Connect()
              }, status.connected ? '已断开' : '隧道已启动')}
            >
              {status.connected ? '断开连接' : '连接 VPN'}
            </button>
          </div>
        </header>

        <div className="content">
          {tab === 'overview' && (
            <>
              <div className="section-title">分流预设</div>
              <div className="preset-grid">
                {presets.map((p) => (
                  <button key={p.id} className="preset" onClick={() => run(async () => {
                    const next = await Svc.ApplyPreset(p.id)
                    setPolicy(next)
                    notify(`已应用：${p.name}`)
                  })}>
                    <div className="preset-name">{p.name}</div>
                    <div className="preset-desc">{p.description}</div>
                  </button>
                ))}
              </div>

              <div className="section-title">实时流量</div>
              <div className="stat-grid">
                <div className="stat"><div className="stat-label">VPN 流量</div><div className="stat-val">{fmtBytes(status.stats.vpnBytes)}</div><div className="stat-sub">{status.stats.vpnPackets} 包</div></div>
                <div className="stat"><div className="stat-label">直连流量</div><div className="stat-val">{fmtBytes(status.stats.directBytes)}</div><div className="stat-sub">{status.stats.directPackets} 包</div></div>
                <div className="stat"><div className="stat-label">NAT 会话</div><div className="stat-val">{status.stats.activeNAT}</div><div className="stat-sub">已识别进程 {status.stats.ownerEntries}</div></div>
                <div className="stat"><div className="stat-label">GeoIP 缓存</div><div className="stat-val">{status.stats.geoHit + status.stats.geoMiss}</div><div className="stat-sub">命中 {status.stats.geoHit} · 丢弃 {status.stats.dropped}</div></div>
              </div>

              <div className="section-title">当前策略</div>
              <div className="policy-summary">
                <div><span>默认走向</span><strong>{policy.defaultVPN ? 'VPN' : '直连'}</strong></div>
                <div><span>进程分流</span><strong>{policy.processMode === 'off' ? '关闭' : policy.processMode === 'include' ? `仅 ${(policy.processRules ?? []).length} 个进程走 VPN` : `${(policy.processRules ?? []).length} 个进程直连`}</strong></div>
                <div><span>国家分流</span><strong>{policy.countryMode === 'off' ? '关闭' : policy.countryMode === 'include' ? `仅 ${(policy.countryRules ?? []).length} 个国家/地区走 VPN` : `${(policy.countryRules ?? []).length} 个国家/地区直连`}</strong></div>
                <div><span>优先级</span><strong>{policy.processFirst ? '进程优先' : '国家优先'}</strong></div>
                <div><span>局域网直连</span><strong>{policy.bypassLAN ? '开启' : '关闭'}</strong></div>
              </div>

              <div className="section-title">GeoIP 查询</div>
              <div className="row">
                <input className="input" placeholder="输入 IP，例如 8.8.8.8" value={ipQuery} onChange={(e) => setIpQuery(e.target.value)} />
                <button className="btn" onClick={() => run(async () => setIpResult(await Svc.GeoIPLookup(ipQuery)))}>查询</button>
                {ipResult && <span className="mono result">{ipResult}</span>}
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
            </>
          )}

          {tab === 'config' && (
            <>
              <div className="section-title">配置文件</div>
              <div className="panel">
                <div className="panel-head">已保存配置</div>
                {profiles.length === 0 && <div className="muted">尚无配置，请在下方导入 AmneziaWG .conf 内容</div>}
                {profiles.map((p) => (
                  <div className="profile-row" key={p.name}>
                    <div className="mono"><strong>{p.name}</strong><div className="muted">{p.address} · {p.endpoint}</div></div>
                    <div className="row">
                      <button className="btn" disabled={status.connected} onClick={() => run(async () => {
                        await Svc.SelectProfile(p.name); await refreshProfiles()
                      }, `已选择 ${p.name}`)}>选择</button>
                      <button className="btn" disabled={status.connected} onClick={() => run(async () => {
                        await Svc.DeleteProfile(p.name); await refreshProfiles()
                      }, '已删除')}>删除</button>
                    </div>
                  </div>
                ))}
              </div>

              <div className="panel">
                <div className="panel-head">导入 AmneziaWG 配置</div>
                <div className="row">
                  <input className="input" placeholder="配置名称，如 myserver" value={newProfileName} onChange={(e) => setNewProfileName(e.target.value)} />
                </div>
                <textarea
                  className="textarea"
                  placeholder={'[Interface]\nPrivateKey = ...\nAddress = 10.8.0.2/32\nJc = 4\n...\n\n[Peer]\nPublicKey = ...\nEndpoint = ...\nAllowedIPs = 0.0.0.0/0'}
                  value={newProfileText}
                  onChange={(e) => setNewProfileText(e.target.value)}
                />
                <button className="btn btn-primary" disabled={!newProfileText.trim()} onClick={() => run(async () => {
                  await Svc.ImportConfig(newProfileName.trim() || 'profile', newProfileText)
                  await refreshProfiles()
                  setNewProfileText('')
                }, '配置已保存')}>导入并保存</button>
              </div>

              <div className="section-title">运行日志</div>
              <div className="logbox">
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

      {toast && <div className={`toast ${toast.err ? 'err' : ''}`}>{toast.text}</div>}
    </div>
  )
}

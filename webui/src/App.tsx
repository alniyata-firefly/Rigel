import { Component, useCallback, useEffect, useState } from 'react';
import type { ErrorInfo, ReactNode } from 'react';
import { App as AntApp, Button, ConfigProvider, message, theme as antTheme } from 'antd';
import zhCN from 'antd/locale/zh_CN';
import {
  AlertTriangle,
  Database,
  Globe2,
  LayoutDashboard,
  LogOut,
  Monitor,
  MonitorSmartphone,
  Moon,
  RefreshCw,
  ScrollText,
  SlidersHorizontal,
  Sun,
  Workflow,
} from 'lucide-react';
import { ApiError, api } from './lib/api';
import type {
  AuthStatusResponse,
  ConfigResponse,
  OverviewResponse,
  RigelConfig,
  SchemaCatalog,
  TraceHop,
} from './lib/api';
import RigelLogo from './components/RigelLogo';
import AuthGate from './components/AuthGate';
import OverviewPage from './pages/OverviewPage';
import ClientsPage from './pages/ClientsPage';
import FlowPage from './pages/FlowPage';
import ResourcesPage from './pages/ResourcesPage';
import AuthZonesPage from './pages/AuthZonesPage';
import LogsPage from './pages/LogsPage';
import SystemPage from './pages/SystemPage';

type NavKey = 'overview' | 'clients' | 'logs' | 'flow' | 'auth_zones' | 'resources' | 'system';
type ThemePref = 'light' | 'dark' | 'system';

class PageErrorBoundary extends Component<
  { resetKey: string; children: ReactNode },
  { error: Error | null }
> {
  state: { error: Error | null } = { error: null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error('Rigel UI render error:', error, info);
  }

  componentDidUpdate(prevProps: { resetKey: string }) {
    if (prevProps.resetKey !== this.props.resetKey && this.state.error) {
      this.setState({ error: null });
    }
  }

  render() {
    if (this.state.error) {
      return (
        <div className="section-card" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <div style={{ fontWeight: 600, color: 'var(--danger)' }}>页面渲染异常</div>
          <div className="mono" style={{ fontSize: 12.5, color: 'var(--muted)' }}>
            {this.state.error.message}
          </div>
          <div>
            <Button
              size="small"
              className="rigel-btn"
              onClick={() => this.setState({ error: null })}
            >
              重试渲染
            </Button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

export interface HighlightTraceState {
  workflowId: string;
  domain: string;
  hops: TraceHop[];
}

const NAV_ITEMS: { key: NavKey; label: string; icon: typeof LayoutDashboard }[] = [
  { key: 'overview', label: '系统概览', icon: LayoutDashboard },
  { key: 'clients', label: '客户端列表', icon: MonitorSmartphone },
  { key: 'logs', label: '系统日志', icon: ScrollText },
  { key: 'flow', label: '流程编排', icon: Workflow },
  { key: 'auth_zones', label: '权威区域', icon: Globe2 },
  { key: 'resources', label: '资源管理', icon: Database },
  { key: 'system', label: '系统设置', icon: SlidersHorizontal },
];

function readTheme(): ThemePref {
  try {
    const v = localStorage.getItem('rigel:theme');
    if (v === 'light' || v === 'dark' || v === 'system') return v;
  } catch {
    /* ignore */
  }
  return 'light';
}

export default function App() {
  const [nav, setNav] = useState<NavKey>('overview');
  const [themePref, setThemePref] = useState<ThemePref>(readTheme);
  const [systemDark, setSystemDark] = useState(
    () => window.matchMedia('(prefers-color-scheme: dark)').matches,
  );
  const [authStatus, setAuthStatus] = useState<AuthStatusResponse | null>(null);
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [schema, setSchema] = useState<SchemaCatalog | null>(null);
  const [configRes, setConfigRes] = useState<ConfigResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [offlineMsg, setOfflineMsg] = useState<string | null>(null);
  const [highlightTrace, setHighlightTrace] = useState<HighlightTraceState | null>(null);

  const dark = themePref === 'dark' || (themePref === 'system' && systemDark);

  useEffect(() => {
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    const handler = (e: MediaQueryListEvent) => setSystemDark(e.matches);
    mq.addEventListener('change', handler);
    return () => mq.removeEventListener('change', handler);
  }, []);

  useEffect(() => {
    document.documentElement.dataset.theme = dark ? 'dark' : 'light';
    document
      .querySelector('meta[name="theme-color"]')
      ?.setAttribute('content', dark ? '#151922' : '#f6f8fb');
    try {
      localStorage.setItem('rigel:theme', themePref);
    } catch {
      /* ignore */
    }
  }, [dark, themePref]);

  const checkAuth = useCallback(async () => {
    try {
      const st = await api.authStatus();
      setAuthStatus(st);
      setOfflineMsg(null);
      return st;
    } catch (err) {
      setOfflineMsg(`无法连接管理接口：${err instanceof Error ? err.message : '网络异常'}`);
      return null;
    }
  }, []);

  const refreshAll = useCallback(async () => {
    setLoading(true);
    try {
      const [ov, sc, cfg] = await Promise.all([api.overview(), api.schema(), api.getConfig()]);
      setOverview(ov);
      setSchema(sc);
      setConfigRes(cfg);
      setOfflineMsg(null);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        await checkAuth();
      } else {
        setOfflineMsg(`无法连接管理接口：${err instanceof Error ? err.message : '网络异常'}`);
      }
    } finally {
      setLoading(false);
    }
  }, [checkAuth]);

  useEffect(() => {
    checkAuth();
  }, [checkAuth]);

  const isAuthed = Boolean(authStatus && !authStatus.setup_required && authStatus.authenticated);

  useEffect(() => {
    if (!isAuthed) return;
    refreshAll();
    const timer = window.setInterval(() => {
      if (!document.hidden) {
        api
          .overview()
          .then((ov) => {
            setOverview(ov);
            setOfflineMsg(null);
          })
          .catch((err) => {
            if (err instanceof ApiError && err.status === 401) {
              checkAuth();
            } else {
              setOfflineMsg(`无法连接管理接口：${err instanceof Error ? err.message : '服务不可达'}`);
            }
          });
      }
    }, 5000);
    return () => window.clearInterval(timer);
  }, [isAuthed, refreshAll, checkAuth]);

  const saveConfig = useCallback(
    async (nextConfig: RigelConfig, reload = true): Promise<boolean> => {
      try {
        await api.putConfig({ config: nextConfig, reload });
        message.success(reload ? '配置已保存并热重载' : '配置已保存');
        await refreshAll();
        return true;
      } catch (err) {
        message.error(err instanceof Error ? err.message : '保存配置失败');
        return false;
      }
    },
    [refreshAll],
  );

  const handleLogout = async () => {
    try {
      await api.authLogout();
    } catch {
      /* ignore */
    }
    setOverview(null);
    setConfigRes(null);
    await checkAuth();
  };

  const openTraceInFlow = useCallback((trace: HighlightTraceState) => {
    setHighlightTrace(trace);
    setNav('flow');
  }, []);

  const activeNav = NAV_ITEMS.find((n) => n.key === nav) ?? NAV_ITEMS[0];

  return (
    <ConfigProvider
      locale={zhCN}
      theme={{
        algorithm: dark ? antTheme.darkAlgorithm : antTheme.defaultAlgorithm,
        token: {
          colorPrimary: dark ? '#879ff0' : '#5e71d2',
          borderRadius: 10,
          fontFamily:
            "'Rigel Inter', 'Rigel HarmonyOS Sans SC', 'PingFang SC', 'Microsoft YaHei', sans-serif",
          colorBgContainer: dark ? '#222836' : '#ffffff',
          colorBgElevated: dark ? '#2a3140' : '#ffffff',
          colorBorder: dark ? 'rgba(226, 232, 240, 0.14)' : 'rgba(148, 163, 184, 0.28)',
        },
      }}
    >
      <AntApp>
        {!authStatus ? (
          <div
            style={{
              minHeight: '100vh',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              color: 'var(--muted)',
              fontSize: 13.5,
            }}
          >
            {offlineMsg ? (
              <div className="section-card" style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                <span>{offlineMsg}</span>
                <Button size="small" className="rigel-btn" onClick={checkAuth}>
                  重试
                </Button>
              </div>
            ) : (
              '正在连接 Rigel...'
            )}
          </div>
        ) : !isAuthed ? (
          <AuthGate
            setupRequired={authStatus.setup_required}
            version={authStatus.version}
            themePref={themePref}
            onChangeTheme={setThemePref}
            onAuthenticated={(username) =>
              setAuthStatus({
                setup_required: false,
                authenticated: true,
                username,
                auth_type: 'password',
                version: authStatus.version,
              })
            }
          />
        ) : (
          <div className="app-shell">
            <aside className="sidebar glass-surface">
              <div className="brand">
                <span className="brand-symbol">
                  <RigelLogo size={22} />
                </span>
                <span>Rigel</span>
              </div>

              <nav className="side-navigation">
                {NAV_ITEMS.map((item) => {
                  const Icon = item.icon;
                  return (
                    <button
                      key={item.key}
                      type="button"
                      className={`nav-item ${nav === item.key ? 'nav-active' : ''}`}
                      onClick={() => setNav(item.key)}
                    >
                      <Icon size={17} strokeWidth={1.75} />
                      <span>{item.label}</span>
                    </button>
                  );
                })}
              </nav>

              <div className="sidebar-bottom">
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 8,
                    fontSize: 12.5,
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <span
                      className="status-dot"
                      style={
                        offlineMsg
                          ? { background: 'var(--danger)', boxShadow: '0 0 0 3px var(--danger-soft)' }
                          : undefined
                      }
                    />
                    <span
                      style={{
                        color: offlineMsg ? 'var(--danger)' : 'var(--success)',
                        fontWeight: 500,
                      }}
                    >
                      {offlineMsg ? '离线' : '在线'}
                    </span>
                  </div>
                  <span className="mono" style={{ fontSize: 11.5, color: 'var(--faint)' }}>
                    v{overview?.version ?? authStatus.version}
                  </span>
                </div>
                <Button
                  size="small"
                  className="rigel-btn"
                  icon={<LogOut size={13} strokeWidth={1.75} />}
                  style={{ width: '100%', marginTop: 10 }}
                  onClick={handleLogout}
                >
                  退出登录
                </Button>
              </div>
            </aside>

            <div className="workspace">
              <header className="topbar glass-surface">
                <div className="topbar-title-group">
                  <h1>{activeNav.label}</h1>
                </div>

                <div className="topbar-tools">
                  <Button
                    className="rigel-btn"
                    icon={<RefreshCw size={14} strokeWidth={1.75} />}
                    loading={loading}
                    onClick={refreshAll}
                  >
                    刷新
                  </Button>
                  <div className="theme-controls" role="group" aria-label="主题切换">
                    <button
                      type="button"
                      className={`theme-btn ${themePref === 'light' ? 'active' : ''}`}
                      onClick={() => setThemePref('light')}
                      title="浅色模式"
                    >
                      <Sun size={14} strokeWidth={1.75} />
                    </button>
                    <button
                      type="button"
                      className={`theme-btn ${themePref === 'dark' ? 'active' : ''}`}
                      onClick={() => setThemePref('dark')}
                      title="深色模式"
                    >
                      <Moon size={14} strokeWidth={1.75} />
                    </button>
                    <button
                      type="button"
                      className={`theme-btn ${themePref === 'system' ? 'active' : ''}`}
                      onClick={() => setThemePref('system')}
                      title="跟随系统"
                    >
                      <Monitor size={14} strokeWidth={1.75} />
                    </button>
                  </div>
                </div>
              </header>

              {offlineMsg && (
                <div
                  className="failover-banner"
                  style={{
                    borderColor: 'rgba(220,78,88,0.45)',
                    background: 'var(--danger-soft)',
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                    <AlertTriangle size={17} strokeWidth={1.75} style={{ color: 'var(--danger)' }} />
                    <span style={{ color: 'var(--ink)', fontSize: 13.5, fontWeight: 500 }}>
                      {offlineMsg}
                    </span>
                  </div>
                  <Button size="small" className="rigel-btn" onClick={refreshAll}>
                    重试
                  </Button>
                </div>
              )}

              <main className="workspace-main">
                <PageErrorBoundary resetKey={nav}>
                  {nav === 'overview' && (
                    <OverviewPage overview={overview} config={configRes?.config ?? null} />
                  )}
                  {nav === 'clients' && (
                    <ClientsPage
                      config={configRes?.config ?? null}
                      overview={overview}
                      onSaveConfig={saveConfig}
                    />
                  )}
                  {nav === 'flow' && (
                    <FlowPage
                      config={configRes?.config ?? null}
                      schema={schema}
                      overview={overview}
                      dark={dark}
                      highlightTrace={highlightTrace}
                      onClearTrace={() => setHighlightTrace(null)}
                      onInspectTrace={openTraceInFlow}
                      onSaveConfig={saveConfig}
                      onRefresh={refreshAll}
                    />
                  )}
                  {nav === 'resources' && (
                    <ResourcesPage
                      config={configRes?.config ?? null}
                      overview={overview}
                      onSaveConfig={saveConfig}
                      onRefresh={refreshAll}
                    />
                  )}
                  {nav === 'auth_zones' && <AuthZonesPage onRefresh={refreshAll} />}
                  {nav === 'logs' && (
                    <LogsPage
                      config={configRes?.config ?? null}
                      overview={overview}
                      onInspectTrace={openTraceInFlow}
                    />
                  )}
                  {nav === 'system' && (
                    <SystemPage
                      configRes={configRes}
                      overview={overview}
                      username={authStatus.username ?? 'admin'}
                      onSaveConfig={saveConfig}
                      onRefresh={refreshAll}
                    />
                  )}
                </PageErrorBoundary>
              </main>
            </div>
          </div>
        )}
      </AntApp>
    </ConfigProvider>
  );
}

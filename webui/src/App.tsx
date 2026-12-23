import { useCallback, useEffect, useState } from 'react';
import { App as AntApp, Button, ConfigProvider, message, theme as antTheme } from 'antd';
import zhCN from 'antd/locale/zh_CN';
import {
  AlertTriangle,
  Compass,
  Database,
  LayoutDashboard,
  Monitor,
  Moon,
  RefreshCw,
  ScrollText,
  SlidersHorizontal,
  Sun,
  Workflow,
} from 'lucide-react';
import { ApiError, api } from './lib/api';
import type {
  ConfigResponse,
  OverviewResponse,
  RigelConfig,
  SchemaCatalog,
  TraceHop,
} from './lib/api';
import OverviewPage from './pages/OverviewPage';
import FlowPage from './pages/FlowPage';
import ResourcesPage from './pages/ResourcesPage';
import LogsPage from './pages/LogsPage';
import SystemPage from './pages/SystemPage';

type NavKey = 'overview' | 'flow' | 'resources' | 'logs' | 'system';
type ThemePref = 'light' | 'dark' | 'system';

export interface HighlightTraceState {
  workflowId: string;
  domain: string;
  hops: TraceHop[];
}

const NAV_ITEMS: { key: NavKey; label: string; icon: typeof LayoutDashboard }[] = [
  { key: 'overview', label: '系统概览', icon: LayoutDashboard },
  { key: 'flow', label: '流程编排', icon: Workflow },
  { key: 'resources', label: '资源管理', icon: Database },
  { key: 'logs', label: '系统日志', icon: ScrollText },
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
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [schema, setSchema] = useState<SchemaCatalog | null>(null);
  const [configRes, setConfigRes] = useState<ConfigResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [updatedText, setUpdatedText] = useState('');
  const [connError, setConnError] = useState<{ auth: boolean; message: string } | null>(null);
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

  const refreshAll = useCallback(async () => {
    setLoading(true);
    try {
      const [ov, sc, cfg] = await Promise.all([api.overview(), api.schema(), api.getConfig()]);
      setOverview(ov);
      setSchema(sc);
      setConfigRes(cfg);
      setConnError(null);
      setUpdatedText(new Date().toLocaleTimeString('zh-CN', { hour12: false }));
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setConnError({
          auth: true,
          message: '管理接口认证失败 (HTTP 401)，请刷新页面重新验证凭据',
        });
      } else {
        setConnError({
          auth: false,
          message: `无法连接 Rigel 管理接口：${err instanceof Error ? err.message : '网络异常'}`,
        });
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshAll();
    const timer = window.setInterval(() => {
      if (!document.hidden) {
        api
          .overview()
          .then((ov) => {
            setOverview(ov);
            setConnError(null);
            setUpdatedText(new Date().toLocaleTimeString('zh-CN', { hour12: false }));
          })
          .catch((err) => {
            if (err instanceof ApiError && err.status === 401) {
              setConnError({
                auth: true,
                message: '管理接口认证失效 (HTTP 401)，请重新认证',
              });
            } else {
              setConnError({
                auth: false,
                message: `后端连接异常：${err instanceof Error ? err.message : '服务不可达'}`,
              });
            }
          });
      }
    }, 5000);
    return () => window.clearInterval(timer);
  }, [refreshAll]);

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

  const openTraceInFlow = useCallback((trace: HighlightTraceState) => {
    setHighlightTrace(trace);
    setNav('flow');
  }, []);

  const anyDegraded = (overview?.resources.failovers ?? []).some((f) => f.degraded);
  const activeNav = NAV_ITEMS.find((n) => n.key === nav) ?? NAV_ITEMS[0];

  const totalResources = configRes
    ? configRes.config.resources.upstreams.length +
      configRes.config.resources.domain_sets.length +
      configRes.config.resources.ip_sets.length +
      configRes.config.resources.adblocks.length +
      configRes.config.resources.local_dns.length +
      configRes.config.resources.caches.length +
      configRes.config.resources.optimizers.length +
      configRes.config.resources.rate_limits.length
    : 0;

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
        <div className="app-shell">
          <aside className="sidebar glass-surface">
            <div className="brand">
              <span className="brand-symbol">
                <Compass size={19} />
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
                    <Icon size={17} />
                    <span>{item.label}</span>
                    {item.key === 'flow' && (
                      <span className="nav-badge numeric">
                        {configRes?.config.workflows.length ?? 0}
                      </span>
                    )}
                    {item.key === 'resources' && (
                      <span className="nav-badge numeric">{totalResources}</span>
                    )}
                  </button>
                );
              })}
            </nav>

            <div className="sidebar-bottom">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12.5 }}>
                <span className={`status-dot ${anyDegraded ? 'degraded' : ''}`} />
                <span
                  style={{
                    color: anyDegraded ? 'var(--warning)' : 'var(--success)',
                    fontWeight: 500,
                  }}
                >
                  {anyDegraded ? '存在切备链路' : '引擎运行正常'}
                </span>
              </div>
              <div className="mono" style={{ marginTop: 6, fontSize: 11.5, color: 'var(--faint)' }}>
                v{overview?.version ?? '0.1.0'}
              </div>
            </div>
          </aside>

          <div className="workspace">
            <header className="topbar glass-surface">
              <div className="topbar-title-group">
                <h1>{activeNav.label}</h1>
                {updatedText && <span className="pill-meta numeric">更新于 {updatedText}</span>}
              </div>

              <div className="topbar-tools">
                <Button
                  className="rigel-btn"
                  icon={<RefreshCw size={14} />}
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
                    <Sun size={14} />
                  </button>
                  <button
                    type="button"
                    className={`theme-btn ${themePref === 'dark' ? 'active' : ''}`}
                    onClick={() => setThemePref('dark')}
                    title="深色模式"
                  >
                    <Moon size={14} />
                  </button>
                  <button
                    type="button"
                    className={`theme-btn ${themePref === 'system' ? 'active' : ''}`}
                    onClick={() => setThemePref('system')}
                    title="跟随系统"
                  >
                    <Monitor size={14} />
                  </button>
                </div>
              </div>
            </header>

            {connError && (
              <div
                className="failover-banner"
                style={{ borderColor: 'rgba(220,78,88,0.45)', background: 'var(--danger-soft)' }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <AlertTriangle size={17} style={{ color: 'var(--danger)', flexShrink: 0 }} />
                  <span style={{ color: 'var(--ink)', fontSize: 13.5, fontWeight: 500 }}>
                    {connError.message}
                  </span>
                </div>
                <Button
                  size="small"
                  className="rigel-btn"
                  onClick={() => (connError.auth ? window.location.reload() : refreshAll())}
                >
                  {connError.auth ? '重新登录' : '重试'}
                </Button>
              </div>
            )}

            <main className="workspace-main">
              {nav === 'overview' && (
                <OverviewPage
                  overview={overview}
                  config={configRes?.config ?? null}
                  onRefresh={refreshAll}
                  onInspectTrace={openTraceInFlow}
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
                  onSaveConfig={saveConfig}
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
              {nav === 'logs' && (
                <LogsPage
                  config={configRes?.config ?? null}
                  overview={overview}
                  onSaveConfig={saveConfig}
                  onInspectTrace={openTraceInFlow}
                />
              )}
              {nav === 'system' && (
                <SystemPage
                  configRes={configRes}
                  overview={overview}
                  onSaveConfig={saveConfig}
                  onRefresh={refreshAll}
                />
              )}
            </main>
          </div>
        </div>
      </AntApp>
    </ConfigProvider>
  );
}

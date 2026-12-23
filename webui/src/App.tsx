import { useCallback, useEffect, useState } from 'react';
import { Button, ConfigProvider, theme as antTheme } from 'antd';
import zhCN from 'antd/locale/zh_CN';
import {
  AlertTriangle,
  Compass,
  Gauge,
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
import type { ConfigResponse, OverviewResponse, PluginMeta } from './lib/api';
import OverviewPage from './pages/OverviewPage';
import LogsPage from './pages/LogsPage';
import EnginePage from './pages/EnginePage';
import OpsPage from './pages/OpsPage';
import SystemPage from './pages/SystemPage';

type NavKey = 'overview' | 'logs' | 'engine' | 'ops' | 'system';
type ThemePref = 'light' | 'dark' | 'system';

const NAV_ITEMS: { key: NavKey; label: string; icon: typeof LayoutDashboard }[] = [
  { key: 'overview', label: '概览', icon: LayoutDashboard },
  { key: 'logs', label: '日志', icon: ScrollText },
  { key: 'engine', label: '规则引擎', icon: Workflow },
  { key: 'ops', label: '运维视图', icon: Gauge },
  { key: 'system', label: '系统管理', icon: SlidersHorizontal },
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
  const [catalog, setCatalog] = useState<PluginMeta[]>([]);
  const [configRes, setConfigRes] = useState<ConfigResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [updatedText, setUpdatedText] = useState('');
  const [connError, setConnError] = useState<{ auth: boolean; message: string } | null>(null);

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
      const [ov, cat, cfg] = await Promise.all([
        api.overview(),
        api.catalog(),
        api.getConfig(),
      ]);
      setOverview(ov);
      setCatalog(cat.plugins);
      setConfigRes(cfg);
      setConnError(null);
      setUpdatedText(new Date().toLocaleTimeString('zh-CN', { hour12: false }));
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setConnError({ auth: true, message: '管理接口认证失败 (HTTP 401)，请刷新页面并重新输入账号密码' });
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
              setConnError({ auth: true, message: '管理接口认证失效 (HTTP 401)，请重新登录认证' });
            } else {
              setConnError({
                auth: false,
                message: `后端轮询连接异常：${err instanceof Error ? err.message : '服务不可达'}`,
              });
            }
          });
      }
    }, 5000);
    return () => window.clearInterval(timer);
  }, [refreshAll]);

  const anyDegraded = (overview?.failovers ?? []).some((f) => f.degraded);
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
                  {item.key === 'engine' && (
                    <span className="nav-badge numeric">{configRes?.config.plugins.length ?? 0}</span>
                  )}
                </button>
              );
            })}
          </nav>

          <div className="sidebar-bottom">
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12.5 }}>
              <span className={`status-dot ${anyDegraded ? 'degraded' : ''}`} />
              <span style={{ color: anyDegraded ? 'var(--warning)' : 'var(--success)', fontWeight: 500 }}>
                {anyDegraded ? '存在切备链路' : '引擎运行正常'}
              </span>
            </div>
            <div className="mono" style={{ marginTop: 6, fontSize: 11.5, color: 'var(--faint)' }}>
              v{overview?.version ?? '1.0.0'}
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
                  title="暗色模式"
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

          <main className="workspace-main">
            {connError && (
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 12,
                  marginBottom: 14,
                  padding: '10px 14px',
                  borderRadius: 12,
                  border: '1px solid rgba(220, 78, 88, 0.35)',
                  background: 'var(--danger-soft)',
                  color: 'var(--danger)',
                  fontSize: 13,
                }}
              >
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                  <AlertTriangle size={15} />
                  <span>{connError.message}</span>
                </span>
                <Button
                  className="rigel-btn"
                  size="small"
                  onClick={() => (connError.auth ? window.location.reload() : refreshAll())}
                >
                  {connError.auth ? '重新认证' : '立即重试'}
                </Button>
              </div>
            )}
            {nav === 'overview' && (
              <OverviewPage
                data={overview}
                plugins={configRes?.config.plugins ?? []}
                catalog={catalog}
                onRefresh={refreshAll}
              />
            )}
            {nav === 'logs' && (
              <LogsPage
                overview={overview}
                plugins={configRes?.config.plugins ?? []}
                catalog={catalog}
              />
            )}
            {nav === 'engine' && (
              <EnginePage
                catalog={catalog}
                config={configRes?.config ?? null}
                graph={configRes?.graph ?? null}
                onSaved={refreshAll}
              />
            )}
            {nav === 'ops' && (
              <OpsPage
                overview={overview}
                config={configRes?.config ?? null}
                onRefresh={refreshAll}
              />
            )}
            {nav === 'system' && (
              <SystemPage configRes={configRes} overview={overview} onSaved={refreshAll} />
            )}
          </main>
        </div>
      </div>
    </ConfigProvider>
  );
}

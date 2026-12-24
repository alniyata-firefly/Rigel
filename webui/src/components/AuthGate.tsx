import { useState } from 'react';
import { Button, Input, message } from 'antd';
import { Lock, Monitor, Moon, Sun, User } from 'lucide-react';
import { api } from '../lib/api';
import RigelLogo from './RigelLogo';

type ThemePref = 'light' | 'dark' | 'system';

interface Props {
  setupRequired: boolean;
  version: string;
  themePref: ThemePref;
  onChangeTheme: (pref: ThemePref) => void;
  onAuthenticated: (username: string) => void;
}

export default function AuthGate({
  setupRequired,
  version,
  themePref,
  onChangeTheme,
  onAuthenticated,
}: Props) {
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [errorText, setErrorText] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorText(null);
    const u = username.trim();
    if (!u) {
      setErrorText('请输入管理员用户名');
      return;
    }
    if (password.length < (setupRequired ? 6 : 1)) {
      setErrorText(setupRequired ? '密码长度至少需要 6 位' : '请输入密码');
      return;
    }
    if (setupRequired && password !== confirmPassword) {
      setErrorText('两次输入的密码不一致');
      return;
    }

    setSubmitting(true);
    try {
      const res = setupRequired
        ? await api.authSetup(u, password)
        : await api.authLogin(u, password);
      message.success(setupRequired ? '管理员账户初始化完成' : '登录成功');
      onAuthenticated(res.username);
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : '认证失败');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      style={{
        minHeight: '100vh',
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'center',
        justifyContent: 'center',
        padding: 24,
        position: 'relative',
      }}
    >
      <div style={{ position: 'fixed', top: 20, right: 20 }}>
        <div className="theme-controls" role="group" aria-label="主题切换">
          <button
            type="button"
            className={`theme-btn ${themePref === 'light' ? 'active' : ''}`}
            onClick={() => onChangeTheme('light')}
            title="浅色模式"
          >
            <Sun size={14} strokeWidth={1.75} />
          </button>
          <button
            type="button"
            className={`theme-btn ${themePref === 'dark' ? 'active' : ''}`}
            onClick={() => onChangeTheme('dark')}
            title="深色模式"
          >
            <Moon size={14} strokeWidth={1.75} />
          </button>
          <button
            type="button"
            className={`theme-btn ${themePref === 'system' ? 'active' : ''}`}
            onClick={() => onChangeTheme('system')}
            title="跟随系统"
          >
            <Monitor size={14} strokeWidth={1.75} />
          </button>
        </div>
      </div>

      <form
        onSubmit={handleSubmit}
        className="glass-surface"
        style={{
          width: '100%',
          maxWidth: 400,
          borderRadius: 22,
          padding: '32px 28px 28px',
          display: 'flex',
          flexDirection: 'column',
          gap: 18,
        }}
      >
        <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 10 }}>
          <div
            className="brand-symbol"
            style={{ width: 52, height: 52, borderRadius: 15 }}
          >
            <RigelLogo size={34} />
          </div>
          <div style={{ textAlign: 'center' }}>
            <h1 style={{ fontSize: 22, letterSpacing: '-0.4px' }}>Rigel</h1>
            <div style={{ fontSize: 13, color: 'var(--muted)', marginTop: 2 }}>
              {setupRequired ? '首次部署初始化管理员账户' : '管理控制台登录'}
            </div>
          </div>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <Input
            size="large"
            prefix={<User size={15} strokeWidth={1.75} style={{ color: 'var(--faint)' }} />}
            placeholder="管理员用户名"
            autoComplete="username"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
          />
          <Input.Password
            size="large"
            prefix={<Lock size={15} strokeWidth={1.75} style={{ color: 'var(--faint)' }} />}
            placeholder={setupRequired ? '设置密码（至少 6 位）' : '输入密码'}
            autoComplete={setupRequired ? 'new-password' : 'current-password'}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
          {setupRequired && (
            <Input.Password
              size="large"
              prefix={<Lock size={15} strokeWidth={1.75} style={{ color: 'var(--faint)' }} />}
              placeholder="再次确认密码"
              autoComplete="new-password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
            />
          )}
        </div>

        {errorText && (
          <div
            style={{
              padding: '8px 12px',
              borderRadius: 10,
              background: 'var(--danger-soft)',
              border: '1px solid rgba(220, 78, 88, 0.35)',
              color: 'var(--danger)',
              fontSize: 12.5,
            }}
          >
            {errorText}
          </div>
        )}

        <Button
          htmlType="submit"
          loading={submitting}
          className="rigel-btn rigel-btn-primary"
          style={{ width: '100%', height: 40, fontSize: 14 }}
        >
          {setupRequired ? '完成初始化并进入控制台' : '登录'}
        </Button>

        <div
          className="mono"
          style={{ textAlign: 'center', fontSize: 11.5, color: 'var(--faint)' }}
        >
          v{version}
        </div>
      </form>
    </div>
  );
}

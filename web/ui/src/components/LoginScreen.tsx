import { useEffect, useRef, useState } from "react";
import { api, ApiError, type LoginMethods, type TpsOption } from "../api";
import { Card, Input } from "../ui/Card";
import { Button } from "../ui/Button";
import { KeyRound, Mail, ExternalLink, ArrowLeft } from "lucide-react";

type Tab = "password" | "email" | "sso";

export function LoginScreen({
  onLoggedIn,
  onBack,
}: {
  onLoggedIn: () => void;
  onBack: () => void;
}) {
  const [methods, setMethods] = useState<LoginMethods | null>(null);
  const [tab, setTab] = useState<Tab>("password");
  const [defaultUser, setDefaultUser] = useState("");
  const [defaultAccountType, setDefaultAccountType] = useState("userid");
  const [defaultPollTps, setDefaultPollTps] = useState(false);

  useEffect(() => {
    api
      .getConfig()
      .then((cfg) => {
        if (cfg.username) setDefaultUser(cfg.username);
        if (cfg.account_type) setDefaultAccountType(cfg.account_type);
        setDefaultPollTps(Boolean(cfg.poll_tps_auth));
      })
      .catch(() => {});
    api
      .loginMethods()
      .then((m) => {
        setMethods(m);
        if (m.tps && m.tps.length > 0 && !(m.login_enable || m.login_enable_ldap)) {
          setTab("sso");
        }
      })
      .catch(() =>
        setMethods({ login_orders: [], login_enable: true, login_enable_ldap: false, tps: [] })
      );
  }, []);

  const tps = methods?.tps ?? [];

  return (
    <Card>
      <button
        onClick={onBack}
        className="mb-4 inline-flex items-center gap-1 text-sm text-ink-muted hover:text-ink"
      >
        <ArrowLeft className="h-4 w-4" /> 重新输入企业代号
      </button>
      <h2 className="mb-4 text-base font-semibold text-ink">登录</h2>

      <div className="mb-5 flex gap-1 rounded-xl bg-cream-200 p-1">
        <TabButton active={tab === "password"} onClick={() => setTab("password")}>
          <KeyRound className="h-4 w-4" /> 密码
        </TabButton>
        <TabButton active={tab === "email"} onClick={() => setTab("email")}>
          <Mail className="h-4 w-4" /> 邮箱验证码
        </TabButton>
        {tps.length > 0 && (
          <TabButton active={tab === "sso"} onClick={() => setTab("sso")}>
            <ExternalLink className="h-4 w-4" /> SSO
          </TabButton>
        )}
      </div>

      {tab === "password" && (
        <PasswordForm
          ldap={methods?.login_enable_ldap ?? false}
          initialUsername={defaultUser}
          initialAccountType={defaultAccountType}
          onLoggedIn={onLoggedIn}
        />
      )}
      {tab === "email" && <EmailForm initialUsername={defaultUser} onLoggedIn={onLoggedIn} />}
      {tab === "sso" && (
        <SsoForm options={tps} initialPoll={defaultPollTps} onLoggedIn={onLoggedIn} />
      )}
    </Card>
  );
}

function TabButton({
  active,
  onClick,
  children,
}: {
  active: boolean;
  onClick: () => void;
  children: React.ReactNode;
}) {
  return (
    <button
      onClick={onClick}
      className={`flex flex-1 items-center justify-center gap-1.5 rounded-lg px-3 py-2 text-sm font-medium transition ${
        active ? "bg-cream-50 text-burnt shadow-sm" : "text-ink-muted hover:text-ink"
      }`}
    >
      {children}
    </button>
  );
}

function PasswordForm({
  ldap,
  initialUsername,
  initialAccountType,
  onLoggedIn,
}: {
  ldap: boolean;
  initialUsername: string;
  initialAccountType: string;
  onLoggedIn: () => void;
}) {
  const [username, setUsername] = useState(initialUsername);
  const [password, setPassword] = useState("");
  const [platform, setPlatform] = useState("feilian");
  const [accountType, setAccountType] = useState(initialAccountType);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState("");

  useEffect(() => {
    if (!username && initialUsername) setUsername(initialUsername);
  }, [initialUsername]);

  useEffect(() => {
    if (initialAccountType) setAccountType(initialAccountType);
  }, [initialAccountType]);

  async function submit() {
    setLoading(true);
    setErr("");
    try {
      await api.loginPassword(
        username,
        password,
        platform,
        platform === "feilian_v1" ? accountType : undefined
      );
      onLoggedIn();
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : "登录失败");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-4">
      <Input
        label="用户名"
        value={username}
        autoFocus
        onChange={(e) => setUsername(e.target.value)}
      />
      <Input
        label="密码"
        type="password"
        value={password}
        onChange={(e) => setPassword(e.target.value)}
        onKeyDown={(e) => e.key === "Enter" && submit()}
      />
      <label className="block">
        <span className="mb-1.5 block text-sm font-medium text-ink-muted">登录方式</span>
        <select
          value={platform}
          onChange={(e) => setPlatform(e.target.value)}
          className="w-full rounded-xl border border-cream-400 bg-cream-50 px-3.5 py-2.5 text-sm outline-none focus:border-burnt focus:ring-2 focus:ring-burnt/15"
        >
          <option value="feilian">飞连密码</option>
          <option value="feilian_v1">飞连密码 (v1)</option>
          {ldap && <option value="ldap">LDAP</option>}
        </select>
      </label>
      {platform === "feilian_v1" && (
        <Input
          label="账号类型 (account_type)"
          value={accountType}
          onChange={(e) => setAccountType(e.target.value)}
          placeholder="userid 或 email"
        />
      )}
      {err && <p className="text-sm text-rust">{err}</p>}
      <Button onClick={submit} loading={loading} className="w-full">
        登录
      </Button>
    </div>
  );
}

function EmailForm({
  initialUsername,
  onLoggedIn,
}: {
  initialUsername: string;
  onLoggedIn: () => void;
}) {
  const [username, setUsername] = useState(initialUsername);
  const [code, setCode] = useState("");
  const [sent, setSent] = useState(false);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState("");

  useEffect(() => {
    if (!username && initialUsername) setUsername(initialUsername);
  }, [initialUsername]);

  async function sendCode() {
    setLoading(true);
    setErr("");
    try {
      await api.emailRequest(username);
      setSent(true);
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : "发送验证码失败");
    } finally {
      setLoading(false);
    }
  }

  async function verify() {
    setLoading(true);
    setErr("");
    try {
      await api.emailVerify(username, code);
      onLoggedIn();
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : "验证码校验失败");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-4">
      <Input
        label="用户名 / 邮箱"
        value={username}
        autoFocus
        onChange={(e) => setUsername(e.target.value)}
      />
      {sent && (
        <Input
          label="邮箱验证码"
          value={code}
          onChange={(e) => setCode(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && verify()}
        />
      )}
      {err && <p className="text-sm text-rust">{err}</p>}
      {!sent ? (
        <Button onClick={sendCode} loading={loading} className="w-full">
          发送验证码
        </Button>
      ) : (
        <div className="flex gap-2">
          <Button variant="secondary" onClick={sendCode} loading={loading}>
            重新发送
          </Button>
          <Button onClick={verify} loading={loading} className="flex-1">
            登录
          </Button>
        </div>
      )}
    </div>
  );
}

const TPS_POLL_INTERVAL_MS = 5000;
const TPS_POLL_TIMEOUT_MS = 180000;

function SsoForm({
  options,
  initialPoll,
  onLoggedIn,
}: {
  options: TpsOption[];
  initialPoll: boolean;
  onLoggedIn: () => void;
}) {
  const [activeOpt, setActiveOpt] = useState<TpsOption | null>(null);
  const [autoPoll, setAutoPoll] = useState(initialPoll);
  const [checking, setChecking] = useState(false);
  const [err, setErr] = useState("");
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    setAutoPoll(initialPoll);
  }, [initialPoll]);

  function stopTimer() {
    if (timerRef.current !== null) {
      window.clearInterval(timerRef.current);
      timerRef.current = null;
    }
  }

  useEffect(() => () => stopTimer(), []);

  async function checkOnce(opt: TpsOption, fromPoll: boolean) {
    if (!fromPoll) setChecking(true);
    try {
      const r = await api.tpsCheck(opt.token, opt.alias);
      if (r.ok) {
        stopTimer();
        setActiveOpt(null);
        onLoggedIn();
        return;
      }
      if (!fromPoll && r.pending) {
        setErr("尚未检测到授权完成，请先在新打开的页面确认登录。");
      }
    } catch (e) {
      stopTimer();
      setActiveOpt(null);
      setErr(e instanceof ApiError ? e.message : "SSO 登录校验失败，请重新发起");
    } finally {
      if (!fromPoll) setChecking(false);
    }
  }

  function startSso(opt: TpsOption) {
    stopTimer();
    setErr("");
    setActiveOpt(opt);
    window.open(opt.login_url, "_blank", "noopener,noreferrer");

    if (autoPoll) {
      const started = Date.now();
      timerRef.current = window.setInterval(() => {
        if (Date.now() - started > TPS_POLL_TIMEOUT_MS) {
          stopTimer();
          setActiveOpt(null);
          setErr("等待第三方登录超时（180s），请重新点击发起。");
          return;
        }
        void checkOnce(opt, true);
      }, TPS_POLL_INTERVAL_MS);
    }
  }

  return (
    <div className="space-y-3">
      <p className="text-sm text-ink-muted">
        点击下方按钮在新标签页完成第三方（飞书 / OIDC 等）登录。
      </p>
      <label className="flex items-center gap-2 text-xs text-ink-muted">
        <input
          type="checkbox"
          checked={autoPoll}
          onChange={(e) => {
            const v = e.target.checked;
            setAutoPoll(v);
            void api.putConfig({ poll_tps_auth: v }).catch(() => {});
          }}
          className="h-3.5 w-3.5 rounded border-cream-400"
        />
        自动每 5s 轮询登录状态（若企业服务端首次查询即销毁票据，请保持关闭并手动确认）
      </label>

      {options.map((o) => (
        <Button
          key={o.token}
          variant="secondary"
          className="w-full justify-between"
          onClick={() => startSso(o)}
          loading={autoPoll && activeOpt?.token === o.token}
        >
          <span>{o.alias || "第三方登录"}</span>
          <ExternalLink className="h-4 w-4" />
        </Button>
      ))}

      {!autoPoll && activeOpt && (
        <Button
          onClick={() => checkOnce(activeOpt, false)}
          loading={checking}
          className="w-full"
        >
          我已在浏览器完成授权，点击确认登录
        </Button>
      )}

      {err && <p className="text-sm text-rust">{err}</p>}

      {options.length === 0 && (
        <p className="text-sm text-ink-faint">当前没有可用的 SSO 登录方式</p>
      )}
    </div>
  );
}

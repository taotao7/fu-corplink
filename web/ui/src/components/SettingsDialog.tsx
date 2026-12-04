import { useEffect, useState } from "react";
import { api, ApiError, type ConfigView } from "../api";
import { Dialog } from "../ui/Dialog";
import { Input } from "../ui/Card";
import { Button } from "../ui/Button";

function splitList(raw: string): string[] {
  return raw
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function joinList(list?: string[] | null): string {
  return (list ?? []).join("\n");
}

export function SettingsDialog({
  open,
  onClose,
}: {
  open: boolean;
  onClose: () => void;
}) {
  const [cfg, setCfg] = useState<ConfigView | null>(null);
  const [addDomains, setAddDomains] = useState("");
  const [addRoutes, setAddRoutes] = useState("");
  const [allowRoutes, setAllowRoutes] = useState("");
  const [disallowRoutes, setDisallowRoutes] = useState("");
  const [saving, setSaving] = useState(false);
  const [copiedSub, setCopiedSub] = useState(false);
  const [err, setErr] = useState("");

  useEffect(() => {
    if (!open) return;
    setErr("");
    api
      .getConfig()
      .then((c) => {
        setCfg(c);
        setAddDomains(joinList(c.vpn_additional_domains));
        setAddRoutes(joinList(c.vpn_additional_routes));
        setAllowRoutes(joinList(c.vpn_allowed_routes));
        setDisallowRoutes(joinList(c.vpn_disallowed_routes));
      })
      .catch((e) => {
        setErr(e instanceof ApiError ? e.message : "读取配置失败");
      });
  }, [open]);

  async function save() {
    if (!cfg) return;
    setSaving(true);
    setErr("");
    try {
      const allowedList = splitList(allowRoutes);
      await api.putConfig({
        socks_listen: cfg.socks_listen,
        vpn_server_name: cfg.vpn_server_name,
        vpn_select_strategy: cfg.vpn_select_strategy,
        route_mode: cfg.route_mode,
        vpn_additional_domains: splitList(addDomains),
        vpn_additional_routes: splitList(addRoutes),
        clear_allowed_routes: allowedList.length === 0,
        vpn_allowed_routes: allowedList.length > 0 ? allowedList : undefined,
        vpn_disallowed_routes: splitList(disallowRoutes),
        force_protocol: cfg.force_protocol,
        upstream_proxy: cfg.upstream_proxy,
        account_type: cfg.account_type,
        poll_tps_auth: cfg.poll_tps_auth,
        sub_token: cfg.sub_token,
      });
      onClose();
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : "保存配置失败");
    } finally {
      setSaving(false);
    }
  }

  const subUrl = cfg
    ? `${window.location.origin}/api/sub${
        cfg.sub_token ? `?token=${encodeURIComponent(cfg.sub_token)}` : ""
      }`
    : "";

  async function copySubUrl() {
    if (!subUrl) return;
    try {
      await navigator.clipboard.writeText(subUrl);
      setCopiedSub(true);
      window.setTimeout(() => setCopiedSub(false), 1500);
    } catch {
      // ignore clipboard denial in insecure contexts
    }
  }

  return (
    <Dialog open={open} onClose={onClose} title="设置">
      {cfg && (
        <div className="max-h-[75vh] space-y-4 overflow-y-auto pr-1">
          <Input
            label="代理监听地址 (socks_listen)"
            value={cfg.socks_listen}
            onChange={(e) => setCfg({ ...cfg, socks_listen: e.target.value })}
          />
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Select
              label="节点选择策略"
              value={cfg.vpn_select_strategy}
              onChange={(v) => setCfg({ ...cfg, vpn_select_strategy: v })}
              options={[
                { value: "default", label: "默认（按顺序首个可达）" },
                { value: "latency", label: "最低延迟" },
              ]}
            />
            <Input
              label="指定节点名称 (vpn_server_name)"
              value={cfg.vpn_server_name}
              onChange={(e) =>
                setCfg({ ...cfg, vpn_server_name: e.target.value })
              }
              placeholder="留空不限，匹配 en_name/name"
            />
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Select
              label="路由模式"
              value={cfg.route_mode}
              onChange={(v) => setCfg({ ...cfg, route_mode: v })}
              options={[
                { value: "full", label: "全局隧道路由 (full)" },
                { value: "split", label: "服务端分流路由 (split)" },
              ]}
            />
            <Select
              label="WireGuard 协议"
              value={cfg.force_protocol}
              onChange={(v) => setCfg({ ...cfg, force_protocol: v })}
              options={[
                { value: "", label: "自动 (protocol_mode)" },
                { value: "udp", label: "强制 UDP" },
                { value: "tcp", label: "强制 TCP" },
              ]}
            />
          </div>

          <TextArea
            label="附加分流域名 (vpn_additional_domains)"
            value={addDomains}
            onChange={setAddDomains}
            placeholder="每行或逗号分隔，如 internal.example.com（支持隧道内 DNS 解析追加 /32）"
          />
          <TextArea
            label="附加路由网段 (vpn_additional_routes)"
            value={addRoutes}
            onChange={setAddRoutes}
            placeholder="每行或逗号分隔 CIDR，如 10.0.0.0/8, 172.16.0.0/12"
          />
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <TextArea
              label="路由白名单 (vpn_allowed_routes)"
              value={allowRoutes}
              onChange={setAllowRoutes}
              placeholder="留空不限制；填写则仅保留交集网段"
              rows={2}
            />
            <TextArea
              label="排除路由网段 (vpn_disallowed_routes)"
              value={disallowRoutes}
              onChange={setDisallowRoutes}
              placeholder="每行或逗号分隔需排除的 CIDR"
              rows={2}
            />
          </div>

          <Input
            label="上游代理 (upstream_proxy)"
            value={cfg.upstream_proxy}
            onChange={(e) =>
              setCfg({ ...cfg, upstream_proxy: e.target.value })
            }
            placeholder="留空禁用；如 http://host.docker.internal:7890 或 http://127.0.0.1:7890"
          />
          <p className="text-xs text-ink-faint">
            与系统级 TUN VPN（如 Stash/Clash）共存时，把 fu-corplink
            的全部出站流量走它的混合代理端口；UDP 不支持代理，此时请把 WireGuard
            协议设为「强制 TCP」。上游代理改动会在下次连接时生效。
          </p>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Input
              label="飞连 v1 账号类型 (account_type)"
              value={cfg.account_type}
              onChange={(e) =>
                setCfg({ ...cfg, account_type: e.target.value })
              }
              placeholder="userid 或 email"
            />
            <label className="flex items-center gap-2 pt-6 text-sm text-ink-muted">
              <input
                type="checkbox"
                checked={cfg.poll_tps_auth}
                onChange={(e) =>
                  setCfg({ ...cfg, poll_tps_auth: e.target.checked })
                }
                className="h-4 w-4 rounded border-cream-400"
              />
              SSO 自动轮询确认 (poll_tps_auth)
            </label>
          </div>

          <div className="space-y-2 rounded-xl border border-cream-300 bg-cream-100/60 p-3">
            <span className="block text-sm font-medium text-ink-muted">
              Bowel / Mihomo 节点订阅
            </span>
            <div className="flex items-center gap-2">
              <input
                type="text"
                readOnly
                value={subUrl}
                onFocus={(e) => e.currentTarget.select()}
                className="min-w-0 flex-1 rounded-xl border border-cream-400 bg-cream-50 px-3 py-2 font-mono text-xs text-ink outline-none"
              />
              <Button variant="secondary" type="button" onClick={copySubUrl}>
                {copiedSub ? "已复制" : "复制"}
              </Button>
            </div>
            <Input
              label="订阅令牌 (sub_token)"
              value={cfg.sub_token ?? ""}
              onChange={(e) => setCfg({ ...cfg, sub_token: e.target.value })}
              placeholder={
                cfg.admin_auth_enabled
                  ? "已开启管理员鉴权，请设置令牌供 ?token= 拉取订阅"
                  : "可选；开启管理员鉴权时用于 ?token= 访问 /api/sub"
              }
            />
          </div>

          {err && <p className="text-sm text-rust">{err}</p>}

          <div className="flex justify-end gap-2 pt-1">
            <Button variant="secondary" onClick={onClose}>
              取消
            </Button>
            <Button onClick={save} loading={saving}>
              保存
            </Button>
          </div>
        </div>
      )}
    </Dialog>
  );
}

function Select({
  label,
  value,
  onChange,
  options,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  options: { value: string; label: string }[];
}) {
  return (
    <label className="block">
      <span className="mb-1.5 block text-sm font-medium text-ink-muted">{label}</span>
      <select
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className="w-full rounded-xl border border-cream-400 bg-cream-50 px-3.5 py-2.5 text-sm outline-none focus:border-burnt focus:ring-2 focus:ring-burnt/15"
      >
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
    </label>
  );
}

function TextArea({
  label,
  value,
  onChange,
  placeholder,
  rows = 2,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  placeholder?: string;
  rows?: number;
}) {
  return (
    <label className="block">
      <span className="mb-1.5 block text-sm font-medium text-ink-muted">{label}</span>
      <textarea
        rows={rows}
        value={value}
        placeholder={placeholder}
        onChange={(e) => onChange(e.target.value)}
        className="w-full rounded-xl border border-cream-400 bg-cream-50 px-3.5 py-2 text-sm outline-none focus:border-burnt focus:ring-2 focus:ring-burnt/15"
      />
    </label>
  );
}

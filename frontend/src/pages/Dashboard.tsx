import { Alert, App, Card, Col, Row, Progress, Tag, Grid, Button, theme } from 'antd';
import {
  PoweroffOutlined,
  ReloadOutlined,
  ToolOutlined,
  PlayCircleOutlined,
  UnorderedListOutlined,
  ControlOutlined,
  DatabaseOutlined,
} from '@ant-design/icons';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { apiClient } from '@/api/client';
import { apiErrorMessage } from '@/api/errors';
import { XrayUpdates } from '@/components/XrayUpdates';
import { LogsModal } from '@/components/LogsModal';
import { BackupModal } from '@/components/BackupModal';
import { ServerInfoCard } from '@/components/ServerInfoCard';
import { useDashboardOverview } from '@/api/overview';
import { useLoadState } from '@/api/loadState';
import { LoadError, LoadStale } from '@/components/LoadState';
import { fmtBytes as fmtBytesRaw } from '@/lib/format';

/** Gauge details live in a narrow column — no decimal from 10 upwards. */
const fmtBytes = (n: number) => (n === 0 ? '0' : fmtBytesRaw(n, { compact: true }));

interface GaugeProps {
  label: string;
  percent: number;
  detail?: string;
  color: string;
}

function Gauge({ label, percent, detail, color }: GaugeProps) {
  const { token } = theme.useToken();
  const screens = Grid.useBreakpoint();
  const safe = Math.min(100, Math.max(0, Math.round(percent)));
  const gaugeSize = screens.sm ? 130 : 110;
  return (
    <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 8 }}>
      <Progress
        type="dashboard"
        percent={safe}
        size={gaugeSize}
        gapDegree={90}
        strokeWidth={4}
        strokeColor={color}
        railColor={token.colorBorderSecondary}
        strokeLinecap="round"
        format={(p) => (
          <span
            style={{
              fontSize: screens.sm ? 22 : 18,
              fontWeight: 600,
              color: token.colorText,
              fontVariantNumeric: 'tabular-nums',
            }}
          >
            {p}%
          </span>
        )}
      />
      <div className="app-gauge-meta" style={{ marginTop: -4 }}>
        <span
          style={{ fontSize: 15, color: token.colorTextSecondary, fontWeight: 500 }}
        >
          {label}
        </span>
        {detail && (
          <span
            className="app-gauge-detail"
            style={{
              fontSize: 13,
              color: token.colorTextTertiary,
              fontVariantNumeric: 'tabular-nums',
              whiteSpace: 'nowrap',
            }}
          >
            {detail}
          </span>
        )}
      </div>
    </div>
  );
}

export function Dashboard() {
  const { t } = useTranslation();
  const { token } = theme.useToken();
  const { message } = App.useApp();
  const screens = Grid.useBreakpoint();
  const isMobile = !screens.md;
  const isMobileSm = !screens.sm;
  const qc = useQueryClient();
  const [updatesOpen, setUpdatesOpen] = useState(false);
  const [logsOpen, setLogsOpen] = useState(false);
  const [backupOpen, setBackupOpen] = useState(false);
  const overview = useDashboardOverview();
  const { data } = overview;
  const page = useLoadState([overview]);

  const xrayAction = useMutation({
    mutationFn: async (action: 'start' | 'stop' | 'restart') =>
      apiClient.post(`/xray/${action}`),
    onSuccess: (_d, action) => {
      qc.invalidateQueries({ queryKey: ['dashboard-overview'] });
      message.success(
        {
          start: t('dashboard.xrayStartedToast'),
          stop: t('dashboard.xrayStoppedToast'),
          restart: t('dashboard.xrayRestartedToast'),
        }[action],
      );
    },
    onError: (err: unknown) => {
      message.error(apiErrorMessage(err) ?? t('common.error'));
    },
  });

  // All hooks called above this point so the order is stable across renders.
  // This page is where the three-state reading was worked out; it now shares the
  // hook with everything else so the two cannot drift apart on the next edit.
  //
  // `failed` is nearly unreachable HERE specifically: a reload seeds `data` from
  // the session snapshot (see `lib/overviewCache`), so from the first frame there
  // is something to show and a dead backend lands in `stale`, not `failed`. On
  // every other page the same hook resolves the other way.
  if (page.blocked) {
    return null;
  }
  if (page.failed) {
    return <LoadError state={page} />;
  }

  const cpu = Math.round(data?.system.cpu_percent ?? 0);
  const memPct = data?.system.memory_total_bytes
    ? Math.round((data.system.memory_used_bytes / data.system.memory_total_bytes) * 100)
    : 0;
  const diskPct = data?.system.disk_total_bytes
    ? Math.round((data.system.disk_used_bytes / data.system.disk_total_bytes) * 100)
    : 0;
  const swapPct = data?.system.swap_total_bytes
    ? Math.round((data.system.swap_used_bytes / data.system.swap_total_bytes) * 100)
    : 0;

  const swapColor =
    swapPct > 80 ? token.colorError : swapPct > 50 ? token.colorWarning : token.colorSuccess;

  return (
    <div className="app-content-reveal">
      {/* "Had data, refetch failed" — the numbers below are the last ones that
          arrived, and without this they would sit there looking live. */}
      <LoadStale state={page} />
      {/* The panel pushes inbounds to the core as protobuf, and that channel
          has no version handshake: an older core reads the same bytes under an
          older field numbering and quietly builds something else. Nothing
          errors, so this banner is the only place it surfaces. */}
      {data?.xray.proto_too_old && (
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 16 }}
          title={t('dashboard.coreTooOldTitle', { version: data.xray.version })}
          description={t('dashboard.coreTooOldDesc')}
          action={
            <Button size="small" onClick={() => setUpdatesOpen(true)}>
              {t('dashboard.coreTooOldAction')}
            </Button>
          }
        />
      )}
      <ServerInfoCard
        ipv4={data?.system.ipv4 ?? null}
        ipv6={data?.system.ipv6 ?? null}
      />
      <Card
        variant="borderless"
        styles={{ body: { padding: isMobile ? 16 : 24 } }}
      >
        <Row gutter={[16, 16]} justify="space-around">
          <Col xs={12} lg={6}>
            <Gauge
              label={t('dashboard.cpu')}
              percent={cpu}
              detail={t('dashboard.cpuCores', { count: data?.system.cpu_cores ?? 0 })}
              color={token.colorPrimary}
            />
          </Col>
          <Col xs={12} lg={6}>
            <Gauge
              label={t('dashboard.memory')}
              percent={memPct}
              detail={`${fmtBytes(data?.system.memory_used_bytes ?? 0)} / ${fmtBytes(data?.system.memory_total_bytes ?? 0)}`}
              color="#06b6d4"
            />
          </Col>
          <Col xs={12} lg={6}>
            <Gauge
              label={t('dashboard.disk')}
              percent={diskPct}
              detail={`${fmtBytes(data?.system.disk_used_bytes ?? 0)} / ${fmtBytes(data?.system.disk_total_bytes ?? 0)}`}
              color="#22d3ee"
            />
          </Col>
          <Col xs={12} lg={6}>
            <Gauge
              label={t('dashboard.swap')}
              percent={swapPct}
              detail={`${fmtBytes(data?.system.swap_used_bytes ?? 0)} / ${fmtBytes(data?.system.swap_total_bytes ?? 0)}`}
              color={swapColor}
            />
          </Col>
        </Row>
      </Card>

      <Row gutter={[16, 16]} style={{ marginTop: 16 }}>
        <Col xs={24} lg={12}>
      <Card
        title={
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 10 }}>
            <span>Xray</span>
            {isMobileSm && data?.xray.version && (
              <Tag
                color="success"
                variant="outlined"
                style={{ margin: 0, fontWeight: 500, fontSize: 11 }}
              >
                {data.xray.version}
              </Tag>
            )}
          </span>
        }
        variant="borderless"
        extra={
          <Tag
            color={data?.xray.running ? 'success' : 'error'}
            variant="filled"
            style={{
              margin: 0,
              fontWeight: 500,
              // Override fill + border so the chip reads as text-only on the
              // card header; antd v6 dropped the `bordered` shorthand, so we
              // have to clear them inline.
              background: 'transparent',
              borderColor: 'transparent',
              display: 'inline-flex',
              alignItems: 'center',
              gap: 6,
            }}
          >
            <span className={`app-status-dot${data?.xray.running ? ' live' : ''}`} />
            {data?.xray.running ? t('dashboard.xrayRunning') : t('dashboard.xrayStopped')}
          </Tag>
        }
        styles={{ body: { padding: 0 } }}
      >
        <Row
          style={{
            borderTop: `1px solid ${token.colorBorderSecondary}`,
          }}
        >
          {data?.xray.running ? (
            <ActionCell
              icon={<PoweroffOutlined />}
              label={t('dashboard.xrayStop')}
              iconOnly={isMobileSm}
              loading={xrayAction.isPending && xrayAction.variables === 'stop'}
              onClick={() => xrayAction.mutate('stop')}
              divider
            />
          ) : (
            <ActionCell
              icon={<PlayCircleOutlined />}
              label={t('dashboard.xrayStart')}
              iconOnly={isMobileSm}
              loading={xrayAction.isPending && xrayAction.variables === 'start'}
              onClick={() => xrayAction.mutate('start')}
              divider
            />
          )}
          <ActionCell
            icon={<ReloadOutlined />}
            label={t('dashboard.xrayRestart')}
            iconOnly={isMobileSm}
            loading={xrayAction.isPending && xrayAction.variables === 'restart'}
            onClick={() => xrayAction.mutate('restart')}
            disabled={!data?.xray.running}
            divider
          />
          <ActionCell
            icon={<ToolOutlined />}
            label={data?.xray.version ?? t('dashboard.xrayNotInstalled')}
            iconOnly={isMobileSm}
            onClick={() => setUpdatesOpen(true)}
          />
        </Row>
      </Card>
        </Col>
        <Col xs={24} lg={12}>
      <Card
        title={t('management.title')}
        variant="borderless"
        styles={{ body: { padding: 0 } }}
      >
        <Row
          style={{
            borderTop: `1px solid ${token.colorBorderSecondary}`,
          }}
        >
          <ActionCell
            icon={<UnorderedListOutlined />}
            label={t('management.logs')}
            iconOnly={isMobileSm}
            onClick={() => setLogsOpen(true)}
            divider
          />
          <ActionCell
            icon={<ControlOutlined />}
            label={t('management.config')}
            iconOnly={isMobileSm}
            onClick={() => message.info(t('management.comingSoon'))}
            divider
          />
          <ActionCell
            icon={<DatabaseOutlined />}
            label={t('management.backup')}
            iconOnly={isMobileSm}
            onClick={() => setBackupOpen(true)}
          />
        </Row>
      </Card>
        </Col>
      </Row>

      <XrayUpdates
        open={updatesOpen}
        onClose={() => setUpdatesOpen(false)}
        currentVersion={data?.xray.version ?? null}
        running={data?.xray.running ?? false}
      />
      <LogsModal open={logsOpen} onClose={() => setLogsOpen(false)} />
      <BackupModal open={backupOpen} onClose={() => setBackupOpen(false)} />
    </div>
  );
}

interface ActionCellProps {
  icon: React.ReactNode;
  label: string;
  onClick: () => void;
  loading?: boolean;
  disabled?: boolean;
  /** Render a vertical divider on the trailing edge of this cell. */
  divider?: boolean;
  /** Hide the label and rely on the icon alone — used on phones to keep
      three actions on a single row without text crowding. */
  iconOnly?: boolean;
}

function ActionCell({
  icon,
  label,
  onClick,
  loading,
  disabled,
  divider,
  iconOnly,
}: ActionCellProps) {
  const { token } = theme.useToken();
  const screens = Grid.useBreakpoint();
  const isMobile = !screens.sm;
  return (
    <Col
      xs={8}
      sm={8}
      style={{
        borderRight: divider ? `1px solid ${token.colorBorderSecondary}` : undefined,
      }}
    >
      <Button
        type="text"
        block
        icon={icon}
        loading={loading}
        disabled={disabled}
        onClick={onClick}
        // Native tooltip so a long-press on iOS / hover on desktop still
        // surfaces the action name when only the icon is visible.
        title={iconOnly ? label : undefined}
        aria-label={iconOnly ? label : undefined}
        style={{
          height: isMobile ? 48 : 56,
          borderRadius: 0,
          color: disabled ? token.colorTextDisabled : token.colorTextSecondary,
          fontSize: 14,
        }}
      >
        {iconOnly ? null : label}
      </Button>
    </Col>
  );
}

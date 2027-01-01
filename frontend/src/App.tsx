import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Layout, Grid, theme } from 'antd';
import { CloseOutlined, MenuUnfoldOutlined } from '@ant-design/icons';
import { useQueryClient } from '@tanstack/react-query';
import { Sidebar } from '@/components/Sidebar';
import { PageShownContext } from '@/components/pageShown';
import { Login } from '@/pages/Login';
import { Dashboard } from '@/pages/Dashboard';
import { Inbounds } from '@/pages/Inbounds';
import { Outbounds } from '@/pages/Outbounds';
import { Clients } from '@/pages/Clients';
import { Rules } from '@/pages/Rules';
import { Nodes } from '@/pages/Nodes';
import { Settings } from '@/pages/Settings';
import { SubscriptionLanding } from '@/pages/SubscriptionLanding';
import { useAuth } from '@/stores/auth';
import {
  useNav,
  isNavPage,
  isSettingsPage,
  settingsSectionOf,
  type NavPage,
} from '@/stores/nav';
import { LAYOUT_MAX_WIDTH, useLayoutWidth } from '@/stores/layoutWidth';
import { SIDEBAR_WIDTH, SIDEBAR_COLLAPSED, MOBILE_DRAWER_Z } from '@/theme/palette';

/** Public route detection. The backend's `/sub/{token}` falls through
 *  to the SPA when the caller asks for HTML (Accept: text/html and no
 *  explicit ?format), so a browser visit lands here. We pick the token
 *  out of `pathname` and render the landing page outside the admin
 *  shell — no auth gate, no sidebar. Token alphabet is intentionally
 *  loose (`[A-Za-z0-9_-]+`) so a future switch to base64url tokens
 *  doesn't require coordinated changes on both ends; today's tokens
 *  are pure lowercase hex from `generate_token()`. */
const SUB_PATH_RE = /^\/sub\/([A-Za-z0-9_-]+)\/?$/;
function subscriptionToken(): string | null {
  const m = window.location.pathname.match(SUB_PATH_RE);
  return m ? m[1] : null;
}

const { Content } = Layout;

const MOBILE_DRAWER = 260;
const BTN_SIZE = 32;
const BTN_TOP = 60;
/** Level with the middle of `.app-nodes-bar`. */
const BTN_TOP_IN_BAR = 19;

/** The content area's slots: each top-level page, and one for all of Settings. */
type Slot = 'dashboard' | 'inbounds' | 'outbounds' | 'rules' | 'clients' | 'nodes' | 'settings';
const SLOTS: readonly Slot[] = [
  'dashboard',
  'inbounds',
  'outbounds',
  'rules',
  'clients',
  'nodes',
  'settings',
];
const slotOf = (page: NavPage): Slot => (isSettingsPage(page) ? 'settings' : page);

/** The longest the other pages wait on the shown one's first answers. */
const STAGE_WAIT_MS = 1500;

/**
 * Which slots are mounted. Every page stays mounted once it is up (see the
 * content area below), but mounting all seven on load made the page on screen
 * wait behind six it does not show: their first renders went ahead of its own,
 * and its rows came about three times later on a reload. So at first only the
 * shown page is up. The rest follow once its first answers are in and painted,
 * one per frame, so a click still gets through between them. A page navigated
 * to comes up at once.
 */
function useMountedSlots(current: NavPage, signedIn: boolean): (slot: Slot) => boolean {
  const qc = useQueryClient();
  const slot = slotOf(current);
  const [visited, setVisited] = useState<ReadonlySet<Slot>>(() => new Set([slot]));
  if (!visited.has(slot)) setVisited(new Set(visited).add(slot));
  /** How many of `SLOTS`, in that order, the staging has brought up. */
  const [staged, setStaged] = useState(0);

  useEffect(() => {
    if (!signedIn) return;
    let cancelled = false;
    let raf = 0;
    let timer = 0;
    let fallback = 0;
    let started = false;
    let unsubscribe = () => {};
    // After the next paint, not ahead of it.
    const afterPaint = (fn: () => void) => {
      raf = requestAnimationFrame(() => {
        timer = window.setTimeout(fn, 0);
      });
    };
    const stage = (n: number) => {
      if (cancelled) return;
      setStaged(n);
      if (n < SLOTS.length) afterPaint(() => stage(n + 1));
    };
    const start = () => {
      if (started) return;
      started = true;
      unsubscribe();
      window.clearTimeout(fallback);
      // Behind the render the answers themselves set off (queued by the query
      // client just before this), then after its paint.
      timer = window.setTimeout(() => afterPaint(() => stage(1)), 0);
    };
    // The shown page's first answers are in once nothing is left in flight.
    // Its queries are already out: children's effects run before this one.
    unsubscribe = qc.getQueryCache().subscribe(() => {
      if (qc.isFetching() === 0) start();
    });
    fallback = window.setTimeout(start, STAGE_WAIT_MS);
    if (qc.isFetching() === 0) start();
    return () => {
      cancelled = true;
      unsubscribe();
      window.clearTimeout(fallback);
      window.clearTimeout(timer);
      cancelAnimationFrame(raf);
    };
  }, [qc, signedIn]);

  return (s: Slot) => visited.has(s) || SLOTS.indexOf(s) < staged;
}

/** Top-level router. Splits public subscription landing from the
 *  admin shell BEFORE either side mounts, so the admin component's
 *  hook ladder (useAuth → useNav → useState → useEffect → …) is never
 *  conditional on the URL. Reads of `window.location.pathname` inside
 *  one component for a route-based branch would be a Rules-of-Hooks
 *  hazard the moment the URL ever changes without a remount. */
export default function App() {
  const subToken = subscriptionToken();
  if (subToken) return <SubscriptionLanding token={subToken} />;
  return <AdminApp />;
}

function AdminApp() {
  const authToken = useAuth((s) => s.token);
  // Active page persists across reloads via localStorage (see stores/nav.ts).
  // Subscribed individually so changing `current` doesn't re-render on every
  // unrelated zustand update.
  const current = useNav((s) => s.current);
  const setCurrent = useNav((s) => s.setCurrent);
  const isUp = useMountedSlots(current, authToken !== null);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [collapsed, setCollapsed] = useState(false);
  const [animX, setAnimX] = useState(0);
  const [animate, setAnimate] = useState(true);
  const screens = Grid.useBreakpoint();
  const { token } = theme.useToken();

  const isMobile = screens.lg !== undefined && !screens.lg;
  const layoutWidth = useLayoutWidth((s) => s.width);
  const sidebarOpen = isMobile ? drawerOpen : !collapsed;
  const lastMobileRef = useRef(isMobile);

  const visualWidth = isMobile
    ? drawerOpen
      ? MOBILE_DRAWER
      : 0
    : collapsed
      ? SIDEBAR_COLLAPSED
      : SIDEBAR_WIDTH;

  const targetX = sidebarOpen ? visualWidth : 0;

  useEffect(() => {
    const breakpointChanged = lastMobileRef.current !== isMobile;
    lastMobileRef.current = isMobile;

    if (breakpointChanged) {
      // Snap to correct position without animation when crossing the desktop/mobile breakpoint
      setAnimate(false);
      setAnimX(targetX);
      const id = requestAnimationFrame(() => setAnimate(true));
      return () => cancelAnimationFrame(id);
    }

    // Mirror Antd Drawer's mount-then-transition pattern: it adds the open class
    // on a second RAF after mounting, which causes a ~30ms delay before its transform
    // animation starts. Wait two animation frames so our button stays in sync.
    //
    // `cancelled` is the source of truth — `cancelAnimationFrame(raf2)` alone
    // isn't enough because there's a window between raf1 firing and raf2
    // being assigned where a new effect run can cancel `raf2 === 0` (no-op)
    // and then the inner callback still calls setAnimX with the captured
    // (now-stale) targetX. The flag short-circuits both callbacks regardless
    // of which raf id we hold.
    //
    // <React.StrictMode> in main.tsx double-invokes effects in dev, so two
    // raf chains are scheduled back-to-back. The first one's cleanup runs
    // (sets cancelled=true) before the second begins — both chains converge
    // on the same setAnimX(targetX) call, so the duplication is harmless.
    // Production builds get a single chain.
    let cancelled = false;
    let raf1 = 0;
    let raf2 = 0;
    raf1 = requestAnimationFrame(() => {
      if (cancelled) return;
      raf2 = requestAnimationFrame(() => {
        if (cancelled) return;
        setAnimX(targetX);
      });
    });
    return () => {
      cancelled = true;
      cancelAnimationFrame(raf1);
      cancelAnimationFrame(raf2);
    };
  }, [targetX, isMobile]);

  const toggle = useCallback(() => {
    if (isMobile) setDrawerOpen((v) => !v);
    else setCollapsed((v) => !v);
  }, [isMobile]);

  const handleNavigate = useCallback(
    (key: string) => {
      // Sidebar's menu items may include keys for things that aren't
      // top-level pages (e.g. logout, or the "settings" accordion parent
      // which only toggles its submenu). Navigate for known NavPages —
      // that includes the `settings-<section>` sub-items.
      if (isNavPage(key)) {
        setCurrent(key);
      }
      setDrawerOpen(false);
    },
    [setCurrent],
  );

  const onDrawerClose = useCallback(() => setDrawerOpen(false), []);

  // The four pages stay mounted (to preserve per-page state) and each runs its
  // own pollers, so they are expensive trees to render. Without this, every
  // AdminApp re-render — including a drawer open/close, which flips
  // `drawerOpen` — would synchronously re-render all four and stall the main
  // thread, which is exactly what made the mobile drawer feel laggy. Memoising
  // the elements gives React a stable reference so it bails out of re-rendering
  // them on unrelated state changes; they still update from their own hooks.
  const dashboardPage = useMemo(() => <Dashboard />, []);
  const inboundsPage = useMemo(() => <Inbounds />, []);
  const outboundsPage = useMemo(() => <Outbounds />, []);
  const rulesPage = useMemo(() => <Rules />, []);
  const clientsPage = useMemo(() => <Clients />, []);
  const nodesPage = useMemo(() => <Nodes />, []);
  // Settings is a full-width page now, driven by the sidebar's accordion.
  // `section` picks which category shows; all sections stay mounted inside so
  // the cross-section "save all" dirty registry survives switching. Defaults to
  // `account` while off the settings pages (the block is display:none then).
  const settingsSection = settingsSectionOf(current) ?? 'account';
  const settingsPage = useMemo(
    () => <Settings section={settingsSection} />,
    [settingsSection],
  );

  if (!authToken) return <Login />;

  return (
    <Layout style={{ minHeight: '100vh' }}>
      <Sidebar
        current={current}
        onNavigate={handleNavigate}
        mobile={isMobile}
        drawerOpen={drawerOpen}
        onDrawerClose={onDrawerClose}
        collapsed={collapsed}
        onToggleCollapsed={toggle}
      />
      <Layout>
        <Content
          style={{
            padding: isMobile ? '16px 12px' : '32px 40px',
            // Capped AND centred. Without the auto margins the whole panel sat
            // against the left edge of a wide monitor with the rest of the
            // screen empty beside it, which is what operators report as a
            // scaling problem. How far the cap may grow is the operator's
            // choice — see `layoutWidth`.
            maxWidth: LAYOUT_MAX_WIDTH[layoutWidth],
            marginInline: 'auto',
            width: '100%',
          }}
        >
          {/* Every page, once up, stays mounted: inactive ones are hidden
              with display:none rather than unmounted. This preserves
              per-page local state (open modals, edit form contents
              in Inbounds, scroll position) across navigation. The pollers
              inside each page keep running while hidden — for a single-admin
              panel that's a negligible cost compared to the UX hit of losing
              the user's in-progress edits when they tap another nav item.
              On load the shown page comes up first, the rest right after it
              (see useMountedSlots). */}
          <div
            className="app-page-fade"
            style={{ display: current === 'dashboard' ? 'block' : 'none' }}
          >
            <PageShownContext.Provider value={current === 'dashboard'}>
              {isUp('dashboard') && dashboardPage}
            </PageShownContext.Provider>
          </div>
          <div
            className="app-page-fade"
            style={{ display: current === 'inbounds' ? 'block' : 'none' }}
          >
            <PageShownContext.Provider value={current === 'inbounds'}>
              {isUp('inbounds') && inboundsPage}
            </PageShownContext.Provider>
          </div>
          <div
            className="app-page-fade"
            style={{ display: current === 'outbounds' ? 'block' : 'none' }}
          >
            <PageShownContext.Provider value={current === 'outbounds'}>
              {isUp('outbounds') && outboundsPage}
            </PageShownContext.Provider>
          </div>
          <div
            className="app-page-fade"
            style={{ display: current === 'rules' ? 'block' : 'none' }}
          >
            <PageShownContext.Provider value={current === 'rules'}>
              {isUp('rules') && rulesPage}
            </PageShownContext.Provider>
          </div>
          <div
            className="app-page-fade"
            style={{ display: current === 'clients' ? 'block' : 'none' }}
          >
            <PageShownContext.Provider value={current === 'clients'}>
              {isUp('clients') && clientsPage}
            </PageShownContext.Provider>
          </div>
          <div
            className="app-page-fade"
            style={{ display: current === 'nodes' ? 'block' : 'none' }}
          >
            <PageShownContext.Provider value={current === 'nodes'}>
              {isUp('nodes') && nodesPage}
            </PageShownContext.Provider>
          </div>
          {/* No `app-page-fade` here, unlike the four above: this one wrapper
              holds BOTH settings pages, so its display never changes when the
              sidebar switches between them and the animation could not replay.
              Settings.tsx puts the fade on the two blocks that do toggle. */}
          <div style={{ display: isSettingsPage(current) ? 'block' : 'none' }}>
            <PageShownContext.Provider value={isSettingsPage(current)}>
              {isUp('settings') && settingsPage}
            </PageShownContext.Provider>
          </div>
        </Content>
      </Layout>

      {isMobile && (
        <button
          type="button"
          onClick={toggle}
          aria-label="toggle sidebar"
          style={{
            position: 'fixed',
            // The Nodes page has a bar of its own on a phone, and a card right
            // under it where the button would otherwise sit.
            top: current === 'nodes' && !screens.md ? BTN_TOP_IN_BAR : BTN_TOP,
            left: 0,
            width: BTN_SIZE,
            height: BTN_SIZE,
            transform: `translateX(${animX}px)`,
            transition: animate
              ? 'transform 0.28s cubic-bezier(0.4, 0, 0.2, 1), top 0.28s cubic-bezier(0.4, 0, 0.2, 1)'
              : 'none',
            background: token.colorBgElevated,
            borderTop: `1px solid ${token.colorBorderSecondary}`,
            borderRight: `1px solid ${token.colorBorderSecondary}`,
            borderBottom: `1px solid ${token.colorBorderSecondary}`,
            borderLeft: 0,
            borderTopLeftRadius: 0,
            borderBottomLeftRadius: 0,
            borderTopRightRadius: 8,
            borderBottomRightRadius: 8,
            color: token.colorTextSecondary,
            cursor: 'pointer',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            fontSize: 12,
            // Above the drawer and its mask — see MOBILE_DRAWER_Z.
            zIndex: MOBILE_DRAWER_Z + 1,
            boxShadow: '0 2px 8px rgba(0,0,0,0.25)',
            padding: 0,
            outline: 'none',
            WebkitTapHighlightColor: 'transparent',
            userSelect: 'none',
            touchAction: 'manipulation',
          }}
        >
          <span
            style={{
              position: 'relative',
              display: 'inline-flex',
              width: 14,
              height: 14,
            }}
          >
            <CloseOutlined
              style={{
                position: 'absolute',
                inset: 0,
                opacity: sidebarOpen ? 1 : 0,
                transform: `rotate(${sidebarOpen ? 0 : 90}deg) scale(${sidebarOpen ? 1 : 0.5})`,
                transition: 'opacity 0.18s ease, transform 0.18s ease',
              }}
            />
            <MenuUnfoldOutlined
              style={{
                position: 'absolute',
                inset: 0,
                opacity: sidebarOpen ? 0 : 1,
                transform: `rotate(${sidebarOpen ? -90 : 0}deg) scale(${sidebarOpen ? 0.5 : 1})`,
                transition: 'opacity 0.18s ease, transform 0.18s ease',
              }}
            />
          </span>
        </button>
      )}
    </Layout>
  );
}

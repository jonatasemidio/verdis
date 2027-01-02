import { Component, type ErrorInfo, type ReactNode, useEffect, useState } from 'react';
import { MotionConfig, motion } from 'motion/react';
import { Compass, UserCheck } from 'lucide-react';
import type { MissionRecord, MissionSnapshot, TelemetryDelta } from '../shared/types';
import { api, openMissionSse } from './api';
import { ControlPlane } from './components/ControlPlane';
import { MyMissions } from './components/MyMissions';

class VerdisErrorBoundary extends Component<{ children: ReactNode }, { hasError: boolean; message: string }> {
  constructor(props: { children: ReactNode }) {
    super(props);
    this.state = { hasError: false, message: '' };
  }

  static getDerivedStateFromError(error: Error) {
    return { hasError: true, message: error.message };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error('[verdis] UI boundary caught error:', error, info.componentStack);
  }

  render() {
    if (this.state.hasError) {
      return (
        <main className="main-container">
          <section className="panel" role="alert">
            <h1 className="panel-title">Verdis Workbench Recovery</h1>
            <p className="empty-note">{this.state.message || 'An unexpected rendering error occurred.'}</p>
            <div className="btn-row">
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => this.setState({ hasError: false, message: '' })}
              >
                Reload Workspace
              </button>
            </div>
          </section>
        </main>
      );
    }
    return this.props.children;
  }
}

type WorkspaceRoute = '/control-plane' | '/my-missions';

function readInitialRoute(): WorkspaceRoute {
  return window.location.pathname === '/my-missions' ? '/my-missions' : '/control-plane';
}

export function App() {
  const [route, setRoute] = useState<WorkspaceRoute>(readInitialRoute);
  const [missions, setMissions] = useState<MissionRecord[]>([]);
  const [activeMissionId, setActiveMissionId] = useState<string | null>(null);
  const [snapshot, setSnapshot] = useState<MissionSnapshot | null>(null);
  const [telemetry, setTelemetry] = useState<TelemetryDelta[]>([]);
  const [sseConnected, setSseConnected] = useState(false);
  const [verificationEngine, setVerificationEngine] = useState('BUILTIN_SANDBOX');

  function navigate(next: WorkspaceRoute) {
    setRoute(next);
    if (window.location.pathname !== next) {
      window.history.pushState({}, '', next);
    }
  }

  useEffect(() => {
    const onPop = () => setRoute(readInitialRoute());
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, []);

  useEffect(() => {
    void api.listMissions().then((res) => {
      setMissions(res.missions);
      setVerificationEngine(res.verificationEngine);
      if (res.missions[0] && !activeMissionId) {
        setActiveMissionId(res.missions[0].id);
      }
    });
  }, []);

  useEffect(() => {
    if (!activeMissionId) return;
    let cancelled = false;
    setTelemetry([]);

    void api.getMission(activeMissionId).then((snap) => {
      if (!cancelled) setSnapshot(snap);
    });

    const closeSse = openMissionSse(
      activeMissionId,
      (delta) => {
        setTelemetry((prev) => {
          if (prev.some((d) => d.seq === delta.seq)) return prev;
          const next = [...prev, delta];
          return next.length > 500 ? next.slice(-500) : next;
        });
      },
      setSseConnected,
    );

    return () => {
      cancelled = true;
      closeSse();
    };
  }, [activeMissionId]);

  function handleMissionUpdated(snap: MissionSnapshot) {
    setSnapshot(snap);
    setActiveMissionId(snap.mission.id);
    setMissions((prev) => {
      const exists = prev.some((m) => m.id === snap.mission.id);
      if (exists) {
        return prev.map((m) => (m.id === snap.mission.id ? snap.mission : m));
      }
      return [snap.mission, ...prev];
    });
  }

  return (
    <MotionConfig reducedMotion="user">
      <div className="app-shell">
        <header className="top-rail">
          <div className="brand-cluster">
            <span className="brand-mark" aria-hidden="true">
              V
            </span>
            <div>
              <div className="brand-title">Verdis</div>
              <span className="brand-tagline">Mission control where agents ship proven work</span>
            </div>
          </div>

          <nav className="workspace-switcher" aria-label="Primary workspaces">
            {(
              [
                { path: '/control-plane', label: 'Control Plane', icon: Compass },
                { path: '/my-missions', label: 'My Missions', icon: UserCheck },
              ] as const
            ).map(({ path, label, icon: Icon }) => (
              <button
                key={path}
                type="button"
                className="workspace-tab"
                aria-current={route === path ? 'page' : undefined}
                onClick={() => navigate(path)}
              >
                {route === path && (
                  <motion.span
                    layoutId="workspaceTabIndicator"
                    className="workspace-tab-pill"
                    transition={{ type: 'spring', stiffness: 420, damping: 32 }}
                  />
                )}
                <Icon size={15} />
                <span>{label}</span>
              </button>
            ))}
          </nav>

          <div className="rail-status">
            {missions.length > 0 && (
              <select
                aria-label="Active mission selector"
                className="mission-select"
                value={activeMissionId ?? ''}
                onChange={(e) => setActiveMissionId(e.target.value)}
              >
                {missions.map((m) => (
                  <option key={m.id} value={m.id}>
                    {m.title} ({m.status})
                  </option>
                ))}
              </select>
            )}
            <span className="sse-pill" aria-label={sseConnected ? 'SSE Connected' : 'SSE Standby'}>
              <span className="sse-dot" />
              {sseConnected ? 'SSE Live' : 'Standby'}
            </span>
          </div>
        </header>

        <VerdisErrorBoundary>
          <main className="main-container">
            {route === '/control-plane' ? (
              <ControlPlane
                snapshot={snapshot}
                telemetry={telemetry}
                verificationEngine={verificationEngine}
                onMissionUpdated={handleMissionUpdated}
                onNavigateMyMissions={() => navigate('/my-missions')}
              />
            ) : (
              <MyMissions onDecisionSigned={handleMissionUpdated} />
            )}
          </main>
        </VerdisErrorBoundary>
      </div>
    </MotionConfig>
  );
}

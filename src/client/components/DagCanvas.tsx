import { useReducedMotion } from 'motion/react';
import type { MissionFlowRecord } from '../../shared/types';

interface DagCanvasProps {
  flows: MissionFlowRecord[];
  selectedFlowId: string | null;
  onSelectFlow: (flowId: string) => void;
}

interface PositionedNode {
  flow: MissionFlowRecord;
  x: number;
  y: number;
  col: number;
}

function computeLayout(flows: MissionFlowRecord[]): PositionedNode[] {
  const depthById = new Map<string, number>();

  const getDepth = (flow: MissionFlowRecord, visited = new Set<string>()): number => {
    const cached = depthById.get(flow.id);
    if (cached !== undefined) return cached;
    if (visited.has(flow.id) || flow.dependsOn.length === 0) return 0;
    visited.add(flow.id);
    let maxDep = 0;
    for (const depId of flow.dependsOn) {
      const depFlow = flows.find((f) => f.id === depId);
      if (depFlow) {
        maxDep = Math.max(maxDep, getDepth(depFlow, visited) + 1);
      }
    }
    depthById.set(flow.id, maxDep);
    return maxDep;
  };

  const columns = new Map<number, MissionFlowRecord[]>();
  for (const flow of flows) {
    const col = getDepth(flow);
    const list = columns.get(col) ?? [];
    list.push(flow);
    columns.set(col, list);
  }

  const nodes: PositionedNode[] = [];
  const colWidth = 230;
  const rowHeight = 104;

  for (const [col, colFlows] of columns.entries()) {
    colFlows.forEach((flow, rowIdx) => {
      nodes.push({
        flow,
        col,
        x: 24 + col * colWidth,
        y: 24 + rowIdx * rowHeight,
      });
    });
  }

  return nodes;
}

function modeTokens(mode: MissionFlowRecord['mode']): { fill: string; stroke: string; badge: string } {
  if (mode === 'DIRECT') {
    return {
      fill: 'var(--color-direct-bg)',
      stroke: 'var(--color-direct-fg)',
      badge: '$0 DIRECT',
    };
  }
  if (mode === 'HUMAN_ONLY') {
    return {
      fill: 'var(--color-human-bg)',
      stroke: 'var(--color-human-fg)',
      badge: 'HUMAN_ONLY',
    };
  }
  return {
    fill: 'var(--color-delegated-bg)',
    stroke: 'var(--color-delegated-fg)',
    badge: 'DELEGATED',
  };
}

export function DagCanvas({ flows, selectedFlowId, onSelectFlow }: DagCanvasProps) {
  const prefersReducedMotion = useReducedMotion();
  const nodes = computeLayout(flows);
  const byId = new Map(nodes.map((n) => [n.flow.id, n]));

  const maxCol = Math.max(0, ...nodes.map((n) => n.col));
  const maxRow = Math.max(
    1,
    ...Array.from(
      nodes.reduce((acc, n) => {
        acc.set(n.col, (acc.get(n.col) ?? 0) + 1);
        return acc;
      }, new Map<number, number>()).values(),
    ),
  );

  const width = Math.max(680, (maxCol + 1) * 230 + 36);
  const height = Math.max(160, maxRow * 104 + 28);

  return (
    <div className="dag-shell" role="region" aria-label="Interactive Event Storming DAG">
      <svg
        className="dag-svg"
        viewBox={`0 0 ${width} ${height}`}
        role="group"
        aria-label="Mission execution directed acyclic graph"
      >
        <defs>
          <marker
            id="verdis-arrow"
            viewBox="0 0 10 10"
            refX="8"
            refY="5"
            markerWidth="6"
            markerHeight="6"
            orient="auto-start-reverse"
          >
            <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--color-ink-tertiary)" />
          </marker>
        </defs>

        {/* Curved Bezier Dependency Edges */}
        {nodes.flatMap((node) =>
          node.flow.dependsOn.map((depId) => {
            const src = byId.get(depId);
            if (!src) return null;
            const x1 = src.x + 190;
            const y1 = src.y + 40;
            const x2 = node.x;
            const y2 = node.y + 40;
            const cx = (x1 + x2) / 2;
            return (
              <path
                key={`${depId}->${node.flow.id}`}
                d={`M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}`}
                fill="none"
                stroke="var(--color-border-strong)"
                strokeWidth={2}
                markerEnd="url(#verdis-arrow)"
              />
            );
          }),
        )}

        {/* Bespoke Domain Node Silhouettes */}
        {nodes.map(({ flow, x, y }) => {
          const style = modeTokens(flow.mode);
          const isSelected = selectedFlowId === flow.id;
          const isProven = flow.status === 'PROVEN';
          const isFailed = flow.status === 'POTEMKIN_REJECTED' || flow.status === 'BUDGET_HALTED';

          return (
            <g
              key={flow.id}
              transform={`translate(${x}, ${y})`}
              onClick={() => onSelectFlow(flow.id)}
              style={{ cursor: 'pointer' }}
              role="button"
              tabIndex={0}
              aria-label={`${flow.code} ${flow.title} (${flow.mode}, ${flow.status})`}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  onSelectFlow(flow.id);
                }
              }}
            >
              <rect
                x={0}
                y={0}
                width={190}
                height={80}
                rx={flow.mode === 'HUMAN_ONLY' ? 18 : 12}
                fill="var(--color-surface)"
                stroke={
                  isFailed
                    ? 'var(--color-danger-fg)'
                    : isProven
                      ? 'var(--color-accent)'
                      : isSelected
                        ? style.stroke
                        : 'var(--color-border-strong)'
                }
                strokeWidth={isSelected || isProven || isFailed ? 2.2 : 1.2}
              />

              {/* Mode Header Pill */}
              <rect x={10} y={10} width={88} height={20} rx={10} fill={style.fill} />
              <text
                x={54}
                y={24}
                textAnchor="middle"
                fontSize={10}
                fontWeight={700}
                fontFamily="var(--font-mono)"
                fill={style.stroke}
              >
                {style.badge}
              </text>

              {/* Flow Code */}
              <text
                x={180}
                y={24}
                textAnchor="end"
                fontSize={11}
                fontWeight={700}
                fontFamily="var(--font-mono)"
                fill="var(--color-ink-secondary)"
              >
                {flow.code}
              </text>

              {/* Truncated Title */}
              <text
                x={10}
                y={48}
                fontSize={12}
                fontWeight={600}
                fontFamily="var(--font-body)"
                fill="var(--color-ink-primary)"
              >
                {flow.title.length > 24 ? `${flow.title.slice(0, 23)}…` : flow.title}
              </text>

              {/* Status & Cost Footer */}
              <text
                x={10}
                y={67}
                fontSize={10.5}
                fontWeight={600}
                fontFamily="var(--font-mono)"
                fill={
                  isFailed
                    ? 'var(--color-danger-fg)'
                    : isProven
                      ? 'var(--color-proven-fg)'
                      : 'var(--color-ink-tertiary)'
                }
              >
                {flow.status}
              </text>
              <text
                x={180}
                y={67}
                textAnchor="end"
                fontSize={10.5}
                fontWeight={600}
                fontFamily="var(--font-mono)"
                fill="var(--color-ink-secondary)"
              >
                ${flow.actualCostUsd > 0 ? flow.actualCostUsd.toFixed(2) : flow.estimatedCostUsd.toFixed(2)}
              </text>

              {/* Live Running Pulse (disabled under prefers-reduced-motion) */}
              {flow.status === 'RUNNING' && !prefersReducedMotion && (
                <circle cx={176} cy={12} r={4} fill="var(--color-accent)">
                  <animate attributeName="opacity" values="1;0.25;1" dur="1.1s" repeatCount="indefinite" />
                </circle>
              )}
            </g>
          );
        })}
      </svg>
    </div>
  );
}

/**
 * Feature-scoped stylesheet injector for the DRISHTI Threat Graph module.
 * - Pure TypeScript module so both Vite and esbuild neutral test bundles load cleanly.
 * - Strict palette continuity: uses ONLY tokens.css variables and color-mix().
 * - Zero raw hex, rgb(), rgba(), or hsl() literals. Zero :root redeclarations.
 */

const STYLE_ID = 'data-drishti-threat-graph-styles';

const THREAT_GRAPH_CSS = `
[data-bc-grid][hidden],
[data-bc-threat-panel][hidden] {
  display: none;
}

.tg-shell {
  display: grid;
  gap: 12px;
  min-width: 0;
}

/* Compact KPI telemetry ribbon matching .soc-kpi styling */
.tg-metrics-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px 18px;
  padding: 10px 16px;
  border-radius: var(--radius-viz);
  border: 1px solid color-mix(in srgb, var(--ink) 12%, transparent);
  background: color-mix(in srgb, var(--sky) 3%, var(--cloud));
}

.tg-metrics-group {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 14px;
}

.tg-metric {
  display: inline-flex;
  align-items: baseline;
  gap: 6px;
  font-family: var(--font-mono);
  font-size: 0.7rem;
  color: color-mix(in srgb, var(--ink) 66%, transparent);
  font-variant-numeric: tabular-nums;
}

.tg-metric strong {
  color: var(--ink);
  font-size: 0.82rem;
  font-weight: 600;
}

.tg-metric.is-accent strong {
  color: var(--sky);
}

.tg-metric.is-alert {
  padding: 2px 8px;
  border-radius: var(--radius-pill);
  border: 1px solid var(--ink);
  background: var(--yellow);
  color: var(--ink);
}

.tg-metric.is-alert strong {
  color: var(--ink);
}

/* Multi-facet Filter Bar */
.tg-filter-card {
  display: grid;
  gap: 10px;
  padding: 14px 16px;
  border-radius: var(--radius-viz);
  border: 1px solid color-mix(in srgb, var(--ink) 12%, transparent);
  background: var(--cloud);
}

.tg-filter-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.tg-filter-label {
  font-family: var(--font-mono);
  font-size: 0.64rem;
  font-weight: 600;
  letter-spacing: 0.1em;
  text-transform: uppercase;
  color: color-mix(in srgb, var(--ink) 56%, transparent);
  margin-right: 2px;
}

.tg-type-chip {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  min-height: 30px;
  padding: 4px 9px;
  border-radius: var(--radius-pill);
  border: 1px solid color-mix(in srgb, var(--ink) 16%, transparent);
  background: transparent;
  color: color-mix(in srgb, var(--ink) 68%, transparent);
  font-family: var(--font-mono);
  font-size: 0.65rem;
  font-weight: 500;
  cursor: pointer;
  transition: background 140ms ease, border-color 140ms ease, color 140ms ease;
}

.tg-type-chip:hover {
  border-color: var(--sky);
  color: var(--ink);
}

.tg-type-chip[aria-pressed="true"] {
  background: var(--ink);
  border-color: var(--ink);
  color: var(--cloud);
}

.tg-type-chip-code {
  font-size: 0.58rem;
  opacity: 0.72;
}

.tg-type-chip[aria-pressed="true"] .tg-type-chip-code {
  color: var(--yellow);
  opacity: 1;
}

.tg-weight-wrap {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  min-height: 34px;
  padding: 0 10px;
  border-radius: 10px;
  border: 1px solid color-mix(in srgb, var(--ink) 14%, transparent);
  background: color-mix(in srgb, var(--sky) 3%, var(--cloud));
}

.tg-range {
  width: 96px;
  accent-color: var(--sky);
  cursor: pointer;
}

.tg-weight-val {
  min-width: 22px;
  text-align: right;
  font-family: var(--font-mono);
  font-size: 0.68rem;
  font-weight: 600;
  color: var(--ink);
  font-variant-numeric: tabular-nums;
}

.tg-switch-btn {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  min-height: 34px;
  padding: 4px 11px;
  border-radius: var(--radius-pill);
  border: 1px solid color-mix(in srgb, var(--ink) 18%, transparent);
  background: var(--cloud);
  color: var(--ink);
  font-family: var(--font-mono);
  font-size: 0.66rem;
  font-weight: 600;
  cursor: pointer;
  transition: background 140ms ease, border-color 140ms ease;
}

.tg-switch-btn:hover {
  border-color: var(--sky);
}

.tg-switch-btn[aria-pressed="true"] {
  background: var(--yellow);
  border-color: var(--ink);
  color: var(--ink);
}

.tg-switch-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  border: 1px solid var(--ink);
  background: transparent;
}

.tg-switch-btn[aria-pressed="true"] .tg-switch-dot {
  background: var(--ink);
}

/* Main Workspace: Interactive Canvas + Non-Destructive Slide-Over Inspector */
.tg-workspace {
  position: relative;
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  border-radius: var(--radius-viz);
  border: 1px solid color-mix(in srgb, var(--ink) 14%, transparent);
  background-color: var(--cloud);
  background-image: radial-gradient(color-mix(in srgb, var(--ink) 16%, transparent) 1px, transparent 1px);
  background-size: 16px 16px;
  overflow: hidden;
  min-height: 620px;
}

.tg-workspace.has-inspector {
  grid-template-columns: minmax(0, 1fr) 368px;
}

.tg-stage {
  position: relative;
  min-width: 0;
  min-height: 620px;
  display: flex;
  flex-direction: column;
}

.tg-canvas-mount {
  position: relative;
  flex: 1;
  min-height: 620px;
  width: 100%;
  touch-action: none;
}

.tg-canvas {
  display: block;
  width: 100%;
  height: 100%;
  cursor: grab;
}

.tg-canvas.is-dragging {
  cursor: grabbing;
}

.tg-canvas.is-pointer {
  cursor: pointer;
}

/* Compact Floating Toolbar inside Canvas */
.tg-toolbar {
  position: absolute;
  top: 12px;
  left: 12px;
  right: 12px;
  z-index: 6;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  pointer-events: none;
}

.tg-toolbar-cluster {
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  padding: 5px 6px;
  border-radius: 14px;
  border: 1px solid color-mix(in srgb, var(--ink) 16%, transparent);
  background: color-mix(in srgb, var(--cloud) 92%, transparent);
  backdrop-filter: blur(10px);
  -webkit-backdrop-filter: blur(10px);
  pointer-events: auto;
}

.tg-tb-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 5px;
  min-height: 30px;
  padding: 4px 10px;
  border-radius: 9px;
  border: 1px solid transparent;
  background: transparent;
  color: color-mix(in srgb, var(--ink) 76%, transparent);
  font-family: var(--font-mono);
  font-size: 0.66rem;
  font-weight: 600;
  cursor: pointer;
  white-space: nowrap;
  transition: background 140ms ease, color 140ms ease, border-color 140ms ease;
}

.tg-tb-btn:hover {
  background: color-mix(in srgb, var(--sky) 10%, transparent);
  color: var(--ink);
}

.tg-tb-btn[aria-pressed="true"],
.tg-tb-btn.is-active {
  background: var(--ink);
  color: var(--cloud);
  border-color: var(--ink);
}

.tg-tb-btn.is-yellow {
  background: var(--yellow);
  color: var(--ink);
  border-color: var(--ink);
}

.tg-tb-btn.is-sky {
  background: var(--sky);
  color: var(--cloud);
  border-color: var(--sky);
}

.tg-tb-select {
  min-height: 30px;
  max-width: 148px;
  padding: 3px 8px;
  border-radius: 8px;
  border: 1px solid color-mix(in srgb, var(--ink) 18%, transparent);
  background: var(--cloud);
  color: var(--ink);
  font-family: var(--font-mono);
  font-size: 0.65rem;
}

.tg-tb-sep {
  width: 1px;
  height: 18px;
  background: color-mix(in srgb, var(--ink) 14%, transparent);
}

.tg-stream-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: color-mix(in srgb, var(--ink) 36%, transparent);
  flex: none;
}

.tg-stream-dot.is-live {
  background: var(--sky);
  box-shadow: 0 0 0 3px color-mix(in srgb, var(--sky) 22%, transparent);
}

.tg-stream-dot.is-mock {
  background: var(--ink);
  box-shadow: 0 0 0 3px color-mix(in srgb, var(--yellow) 75%, transparent);
}

/* Floating Analytical Sub-Bar (Path Trace & Active Isolation banners) */
.tg-path-bar {
  position: absolute;
  top: 62px;
  left: 12px;
  z-index: 6;
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  max-width: calc(100% - 24px);
  padding: 7px 10px;
  border-radius: 12px;
  border: 1px solid color-mix(in srgb, var(--ink) 16%, transparent);
  background: color-mix(in srgb, var(--cloud) 95%, transparent);
  backdrop-filter: blur(8px);
  -webkit-backdrop-filter: blur(8px);
  font-family: var(--font-mono);
  font-size: 0.66rem;
}

.tg-path-bar[hidden] {
  display: none;
}

/* Legend Strip pinned bottom-left */
.tg-legend {
  position: absolute;
  left: 12px;
  bottom: 12px;
  z-index: 5;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px 14px;
  max-width: calc(100% - 196px);
  padding: 7px 12px;
  border-radius: 12px;
  border: 1px solid color-mix(in srgb, var(--ink) 12%, transparent);
  background: color-mix(in srgb, var(--cloud) 90%, transparent);
  backdrop-filter: blur(8px);
  -webkit-backdrop-filter: blur(8px);
  font-family: var(--font-mono);
  font-size: 0.62rem;
  color: color-mix(in srgb, var(--ink) 72%, transparent);
}

.tg-legend-item {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  white-space: nowrap;
}

.tg-swatch {
  width: 9px;
  height: 9px;
  border-radius: 50%;
  border: 1.5px solid var(--ink);
  flex: none;
}

.tg-swatch.is-healthy {
  background: var(--cloud);
  border-color: color-mix(in srgb, var(--ink) 45%, transparent);
}

.tg-swatch.is-warning {
  background: color-mix(in srgb, var(--sky) 18%, var(--cloud));
  border-color: var(--sky);
}

.tg-swatch.is-high {
  background: var(--sky);
  border-color: var(--sky);
}

.tg-swatch.is-compromised {
  background: var(--yellow);
  border-color: var(--ink);
}

.tg-swatch.is-quarantined {
  background: var(--cloud);
  border-style: dashed;
  border-color: var(--ink);
}

.tg-line-swatch {
  width: 18px;
  height: 0;
  border-top: 2px dashed color-mix(in srgb, var(--ink) 55%, transparent);
}

/* Collapsible Minimap pinned bottom-right */
.tg-minimap-wrap {
  position: absolute;
  right: 12px;
  bottom: 12px;
  z-index: 5;
  display: grid;
  gap: 4px;
  padding: 6px;
  border-radius: 12px;
  border: 1px solid color-mix(in srgb, var(--ink) 16%, transparent);
  background: color-mix(in srgb, var(--cloud) 94%, transparent);
  backdrop-filter: blur(8px);
  -webkit-backdrop-filter: blur(8px);
}

.tg-minimap-wrap[hidden] {
  display: none;
}

.tg-minimap-label {
  display: flex;
  justify-content: space-between;
  font-family: var(--font-mono);
  font-size: 0.58rem;
  letter-spacing: 0.1em;
  text-transform: uppercase;
  color: color-mix(in srgb, var(--ink) 56%, transparent);
}

.tg-minimap-canvas {
  display: block;
  width: 156px;
  height: 98px;
  border-radius: 7px;
  border: 1px solid color-mix(in srgb, var(--ink) 10%, transparent);
  background: var(--cloud);
  cursor: pointer;
}

/* Hover Tooltip inside Canvas */
.tg-tooltip {
  position: absolute;
  z-index: 8;
  pointer-events: none;
  max-width: 240px;
  padding: 8px 10px;
  border-radius: 10px;
  border: 1px solid var(--ink);
  background: var(--ink);
  color: var(--cloud);
  font-family: var(--font-mono);
  font-size: 0.65rem;
  line-height: 1.45;
  display: grid;
  gap: 3px;
}

.tg-tooltip[hidden] {
  display: none;
}

.tg-tooltip-sub {
  color: color-mix(in srgb, var(--cloud) 72%, transparent);
}

/* Non-destructive Slide-Over Inspector Drawer */
.tg-inspector {
  display: flex;
  flex-direction: column;
  gap: 14px;
  padding: 18px;
  background: var(--cloud);
  border-left: 1px solid color-mix(in srgb, var(--ink) 14%, transparent);
  max-height: 620px;
  overflow-y: auto;
  animation: tgDrawerSlide 180ms cubic-bezier(0.2, 0.8, 0.2, 1);
}

.tg-inspector[hidden] {
  display: none;
}

@keyframes tgDrawerSlide {
  from {
    opacity: 0;
    transform: translateX(18px);
  }
  to {
    opacity: 1;
    transform: none;
  }
}

.tg-inspector-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
  padding-bottom: 12px;
  border-bottom: 1px solid color-mix(in srgb, var(--ink) 12%, transparent);
}

.tg-inspector-title {
  margin: 4px 0 0;
  font-family: var(--font-display);
  font-size: 1.05rem;
  font-weight: 600;
  letter-spacing: -0.025em;
  color: var(--ink);
  word-break: break-word;
}

.tg-inspector-close {
  width: 32px;
  height: 32px;
  border-radius: var(--radius-pill);
  border: 1px solid color-mix(in srgb, var(--ink) 16%, transparent);
  background: var(--cloud);
  color: var(--ink);
  font-size: 1.1rem;
  line-height: 1;
  display: grid;
  place-items: center;
  cursor: pointer;
  flex: none;
}

.tg-inspector-close:hover {
  border-color: var(--sky);
}

.tg-actions-grid {
  display: grid;
  grid-template-columns: 1fr;
  gap: 6px;
}

.tg-action-btn {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  width: 100%;
  min-height: 34px;
  padding: 6px 11px;
  border-radius: 10px;
  border: 1px solid color-mix(in srgb, var(--ink) 18%, transparent);
  background: color-mix(in srgb, var(--sky) 4%, var(--cloud));
  color: var(--ink);
  font-family: var(--font-mono);
  font-size: 0.68rem;
  font-weight: 600;
  cursor: pointer;
  text-align: left;
  transition: background 140ms ease, border-color 140ms ease;
}

.tg-action-btn:hover {
  border-color: var(--sky);
  background: color-mix(in srgb, var(--sky) 10%, var(--cloud));
}

.tg-action-btn.is-primary {
  background: var(--ink);
  border-color: var(--ink);
  color: var(--cloud);
}

.tg-action-btn.is-primary:hover {
  background: var(--sky);
  border-color: var(--sky);
}

.tg-kv-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
  margin: 0;
}

.tg-kv {
  display: grid;
  gap: 3px;
  padding: 8px 10px;
  border-radius: 10px;
  border: 1px solid color-mix(in srgb, var(--ink) 10%, transparent);
  background: color-mix(in srgb, var(--sky) 2.5%, var(--cloud));
}

.tg-kv dt {
  font-family: var(--font-mono);
  font-size: 0.6rem;
  text-transform: uppercase;
  letter-spacing: 0.08em;
  color: color-mix(in srgb, var(--ink) 56%, transparent);
}

.tg-kv dd {
  margin: 0;
  font-family: var(--font-mono);
  font-size: 0.72rem;
  color: var(--ink);
  word-break: break-word;
  font-variant-numeric: tabular-nums;
}

.tg-tag-list {
  display: flex;
  flex-wrap: wrap;
  gap: 5px;
}

.tg-risk-bar {
  height: 7px;
  border-radius: var(--radius-pill);
  background: color-mix(in srgb, var(--ink) 10%, transparent);
  overflow: hidden;
}

.tg-risk-fill {
  display: block;
  height: 100%;
  border-radius: var(--radius-pill);
  background: var(--sky);
}

.tg-risk-fill.is-critical {
  background: var(--yellow);
  border-right: 1px solid var(--ink);
}

.tg-sample-list {
  display: grid;
  gap: 7px;
}

.tg-sample-item {
  display: grid;
  gap: 4px;
  padding: 9px 10px;
  border-radius: 10px;
  border: 1px solid color-mix(in srgb, var(--ink) 11%, transparent);
  background: color-mix(in srgb, var(--sky) 3%, var(--cloud));
  font-size: 0.74rem;
}

.tg-sample-meta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  font-family: var(--font-mono);
  font-size: 0.62rem;
  color: color-mix(in srgb, var(--ink) 60%, transparent);
}

.tg-community-strip {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.tg-comm-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 3px 8px;
  border-radius: var(--radius-pill);
  border: 1px solid color-mix(in srgb, var(--ink) 16%, transparent);
  background: var(--cloud);
  font-family: var(--font-mono);
  font-size: 0.62rem;
  color: var(--ink);
}

.tg-empty-overlay {
  position: absolute;
  inset: 0;
  z-index: 4;
  display: grid;
  place-items: center;
  padding: 24px;
  pointer-events: none;
}

.tg-empty-overlay[hidden] {
  display: none;
}

.tg-empty-card {
  pointer-events: auto;
  display: grid;
  gap: 10px;
  justify-items: center;
  text-align: center;
  max-width: 340px;
  padding: 20px;
  border-radius: var(--radius-viz);
  border: 1px solid color-mix(in srgb, var(--ink) 18%, transparent);
  background: color-mix(in srgb, var(--cloud) 96%, transparent);
  font-size: 0.84rem;
}

@media (max-width: 1120px) {
  .tg-workspace.has-inspector {
    grid-template-columns: minmax(0, 1fr);
  }
  .tg-inspector {
    position: absolute;
    top: 0;
    right: 0;
    bottom: 0;
    z-index: 12;
    width: min(368px, 100%);
    max-height: none;
    box-shadow: -12px 0 32px color-mix(in srgb, var(--ink) 18%, transparent);
  }
  .tg-legend {
    max-width: calc(100% - 24px);
    bottom: 118px;
  }
}

@media (max-width: 720px) {
  .tg-workspace,
  .tg-stage,
  .tg-canvas-mount {
    min-height: 520px;
  }
  .tg-path-bar {
    top: 104px;
  }
  .tg-minimap-wrap {
    display: none;
  }
  .tg-legend {
    bottom: 10px;
    max-width: calc(100% - 20px);
  }
}

@media (prefers-reduced-motion: reduce) {
  .tg-inspector {
    animation: none;
  }
  .tg-type-chip,
  .tg-tb-btn,
  .tg-switch-btn,
  .tg-action-btn {
    transition: none;
  }
}
`;

export function injectThreatGraphStyles(): void {
  if (typeof document === 'undefined' || !document.head) return;
  if (document.head.querySelector(`style[${STYLE_ID}]`)) return;
  const style = document.createElement('style');
  style.setAttribute(STYLE_ID, '1');
  style.textContent = THREAT_GRAPH_CSS;
  document.head.appendChild(style);
}

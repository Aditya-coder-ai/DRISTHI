/**
 * Shared Attacker Dossier slide-over component.
 * Reusable from #overview (Incident Detail Drawer), #intelligence Rule Detections
 * (Alert Inspection Drawer), and #intelligence Correlated Kill-Chains.
 *
 * Fetches narrative and timeline in parallel via Promise.allSettled so one
 * failing sub-request never blanks the other half of the dossier.
 */

import { escHtml } from '../utils/dom';
import { redactIntelText } from './redaction';
import type { DashboardStore } from './store';
import type { ApiOutcome, AttackerNarrative, AttackerTimeline } from './types';
import {
  badge,
  emptyState,
  errorState,
  formatTimestamp,
  serviceChip,
  skeleton,
  type OverlayController,
} from './ui';

export interface OpenAttackerDossierOptions {
  store: DashboardStore;
  drawer: OverlayController;
  announce: (msg: string) => void;
  attackerId: string;
  sourceIpHint?: string | null;
}

let activeDossierSeq = 0;

function formatApiError(outcome: Extract<ApiOutcome<unknown>, { ok: false }>): {
  kind: 'empty' | 'error';
  message: string;
  retryable: boolean;
} {
  if (outcome.status === 401) {
    return { kind: 'error', message: 'Check workspace API key (401 Unauthorized).', retryable: true };
  }
  if (outcome.status === 403) {
    return { kind: 'error', message: 'API key lacks access to intelligence endpoints (403 Forbidden).', retryable: false };
  }
  if (outcome.status === 404 || outcome.kind === 'not_found') {
    return { kind: 'empty', message: 'No profile yet for this attacker.', retryable: false };
  }
  return { kind: 'error', message: outcome.message || 'Network failure loading intelligence data.', retryable: true };
}

function sophisticationBadge(rawTier: string): string {
  const clean = redactIntelText(rawTier, 'Unknown', 64);
  const lower = clean.toLowerCase();
  let variant = 'muted';
  if (lower.includes('apt') || lower.includes('advanced')) variant = 'critical';
  else if (lower.includes('targeted')) variant = 'high';
  else if (lower.includes('opportunistic')) variant = 'suspicious';
  return `<span class="soc-badge soc-badge-${variant}" data-dossier-tier="${escHtml(clean)}"><i class="soc-badge-dot" aria-hidden="true"></i><span>${escHtml(clean)}</span></span>`;
}

function renderNarrativeSection(
  outcome: ApiOutcome<AttackerNarrative> | null,
  attackerId: string,
): string {
  if (!outcome) {
    return errorState('Narrative request did not complete.', 'data-dossier-retry');
  }
  if (!outcome.ok) {
    const info = formatApiError(outcome);
    if (info.kind === 'empty') {
      return emptyState(info.message);
    }
    return info.retryable
      ? errorState(info.message, 'data-dossier-retry')
      : `<div class="soc-error" role="alert"><p>${escHtml(info.message)}</p></div>`;
  }

  const n = outcome.data;
  // Backend orchestrator.py returns HTTP 200 with Unknown/unknown when profile is absent from memory.
  if (n.sophistication === 'Unknown' && n.source_ip === 'unknown') {
    return emptyState(`No profile yet for ${attackerId}. Profiles are held in memory by the backend and populate as threats are ingested.`);
  }

  const trajectory =
    typeof n.risk_trajectory === 'string' && n.risk_trajectory.trim()
      ? redactIntelText(n.risk_trajectory, '', 32)
      : '';

  return `
    <section class="soc-card soc-card-soft soc-dossier-section" aria-label="Attacker behavioral narrative" data-dossier-narrative>
      <div class="soc-card-head">
        <h3 class="soc-card-title">Behavioral Profile</h3>
        <div class="soc-inline-actions">
          ${sophisticationBadge(n.sophistication)}
          ${badge(n.severity)}
        </div>
      </div>

      <div class="soc-dossier-metrics">
        <div class="soc-dossier-metric">
          <span class="soc-kpi-label">Risk Score</span>
          <strong class="soc-dossier-score mono">${Math.round(n.risk_score)}<span class="soc-dossier-denom">/100</span></strong>
        </div>
        <div class="soc-dossier-metric">
          <span class="soc-kpi-label">Trajectory</span>
          <span class="soc-chip mono">${trajectory ? escHtml(trajectory) : 'Not returned by API'}</span>
        </div>
        <div class="soc-dossier-metric">
          <span class="soc-kpi-label">Source IP</span>
          <span class="mono">${escHtml(redactIntelText(n.source_ip, '—', 64))}</span>
        </div>
      </div>

      <div class="soc-field">
        <span class="soc-kpi-label">Narrative</span>
        <p class="soc-dossier-story">${escHtml(redactIntelText(n.story, 'No narrative available.', 1000))}</p>
      </div>

      <div class="soc-field">
        <span class="soc-kpi-label">Stages Observed</span>
        <div class="soc-incident-chips">
          ${
            n.stages_observed.length
              ? n.stages_observed.map((st) => `<span class="soc-chip mono">${escHtml(redactIntelText(st, '', 48))}</span>`).join('')
              : '<span class="soc-time">None recorded</span>'
          }
        </div>
      </div>

      <div class="soc-field">
        <span class="soc-kpi-label">Targeted Assets</span>
        <div class="soc-incident-chips">
          ${
            n.targeted_assets.length
              ? n.targeted_assets.map((asset) => `<span class="soc-chip mono">${escHtml(redactIntelText(asset, '', 64))}</span>`).join('')
              : '<span class="soc-time">None recorded</span>'
          }
        </div>
      </div>

      <div class="soc-field">
        <span class="soc-kpi-label">Recommended Actions</span>
        ${
          n.recommendations.length
            ? `<ul class="soc-action-list">${n.recommendations.map((rec) => `<li>${escHtml(redactIntelText(rec, '', 280))}</li>`).join('')}</ul>`
            : '<span class="soc-time">No recommendations returned.</span>'
        }
      </div>
    </section>
  `;
}

function renderTimelineSection(outcome: ApiOutcome<AttackerTimeline> | null): string {
  if (!outcome) {
    return errorState('Timeline request did not complete.', 'data-dossier-retry');
  }
  if (!outcome.ok) {
    const info = formatApiError(outcome);
    if (info.kind === 'empty') {
      return emptyState(info.message);
    }
    return info.retryable
      ? errorState(info.message, 'data-dossier-retry')
      : `<div class="soc-error" role="alert"><p>${escHtml(info.message)}</p></div>`;
  }

  const tl = outcome.data;
  if (!tl.milestones.length) {
    return `
      <section class="soc-dossier-section" aria-label="Attacker chronological timeline" data-dossier-timeline>
        <span class="soc-kpi-label">Chronological Timeline</span>
        ${emptyState('No timeline milestones recorded for this attacker yet.')}
      </section>
    `;
  }

  return `
    <section class="soc-dossier-section" aria-label="Attacker chronological timeline" data-dossier-timeline>
      <div class="soc-card-head">
        <span class="soc-kpi-label">Chronological Timeline (${tl.milestones.length})</span>
        <span class="soc-time">${escHtml(formatTimestamp(tl.first_seen))} &rarr; ${escHtml(formatTimestamp(tl.last_seen))}</span>
      </div>
      <div class="soc-timeline">
        ${tl.milestones
          .map(
            (m) => `
          <div class="soc-timeline-item">
            <div class="soc-timeline-head">
              <div class="soc-inline-actions">
                ${serviceChip(m.source_service)}
                <span class="soc-chip mono">${escHtml(redactIntelText(m.stage, 'STAGE', 36))}</span>
                ${m.mitre_id ? `<span class="soc-chip mono">${escHtml(redactIntelText(m.mitre_id, '', 24))}</span>` : ''}
                ${badge(m.severity)}
              </div>
              <span class="soc-time">${escHtml(formatTimestamp(m.timestamp))}</span>
            </div>
            <p class="soc-timeline-cmd">${escHtml(redactIntelText(m.summary, m.event_type, 280))}</p>
            <div class="soc-incident-chips">
              <span class="soc-chip mono">${escHtml(redactIntelText(m.asset_id, 'decoy', 64))}</span>
              <span class="soc-chip mono">${escHtml(redactIntelText(m.event_type, 'event', 48))}</span>
            </div>
          </div>`,
          )
          .join('')}
      </div>
    </section>
  `;
}

export async function openAttackerDossier(opts: OpenAttackerDossierOptions): Promise<void> {
  const cleanId = opts.attackerId.trim();
  const reqSeq = ++activeDossierSeq;
  const reqAbort = new AbortController();

  const headerTitle = opts.sourceIpHint
    ? `${redactIntelText(opts.sourceIpHint, cleanId, 64)}`
    : redactIntelText(cleanId, 'Unknown attacker', 64);

  opts.drawer.open({
    kicker: `Attacker Dossier · ${cleanId}`,
    title: headerTitle,
    bodyHtml: skeleton(4),
    onClose: () => {
      reqAbort.abort();
    },
  });

  if (!cleanId) {
    opts.drawer.getBody().innerHTML = emptyState('No attacker profile ID available for this record.');
    return;
  }

  opts.announce(`Loading attacker dossier for ${headerTitle}.`);

  const [narrSettled, tlSettled] = await Promise.allSettled([
    opts.store.api.getAttackerNarrative(cleanId, reqAbort.signal),
    opts.store.api.getAttackerTimeline(cleanId, reqAbort.signal),
  ]);

  if (reqSeq !== activeDossierSeq || reqAbort.signal.aborted || !opts.drawer.isOpen()) {
    return;
  }

  const narrOutcome = narrSettled.status === 'fulfilled' ? narrSettled.value : null;
  const tlOutcome = tlSettled.status === 'fulfilled' ? tlSettled.value : null;

  if (
    (narrOutcome && !narrOutcome.ok && (narrOutcome.kind === 'aborted' || narrOutcome.kind === 'stale')) ||
    (tlOutcome && !tlOutcome.ok && (tlOutcome.kind === 'aborted' || tlOutcome.kind === 'stale'))
  ) {
    return;
  }

  const body = opts.drawer.getBody();
  body.innerHTML = `
    <div class="soc-dossier-wrap">
      ${renderNarrativeSection(narrOutcome, cleanId)}
      ${renderTimelineSection(tlOutcome)}
    </div>
  `;

  body.querySelectorAll<HTMLButtonElement>('[data-dossier-retry]').forEach((btn) => {
    btn.addEventListener('click', () => {
      void openAttackerDossier(opts);
    });
  });

  opts.announce(`Attacker dossier loaded for ${headerTitle}.`);
}

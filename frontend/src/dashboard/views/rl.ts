/**
 * View 3: #rl — Adaptive RL Deception Console
 * Policy control strip (disabled | shadow | active w/ warning confirm, serving alpha),
 * FIG. 04 offline benchmark bars (exact linucb_v2_metrics.json values), and
 * expandable decision log with live rl.action_selected WS updates.
 */

import { escHtml } from '../../utils/dom';
import { LINUCB_V2_OFFLINE_BENCHMARKS } from '../constants';
import type { ViewHandle } from '../router';
import type { DashboardStore } from '../store';
import type { RLDecision, RLExecutionMode, RLPolicy } from '../types';
import {
  badge,
  emptyState,
  errorState,
  formatTimestamp,
  serviceChip,
  skeleton,
  viewHeader,
} from '../ui';

const MAX_DECISIONS = 50;

export interface RLViewDeps {
  store: DashboardStore;
  announce: (msg: string) => void;
}

export function createRLView(deps: RLViewDeps): ViewHandle {
  let root: HTMLElement | null = null;
  let abortCtrl: AbortController | null = null;
  let unsubWs: (() => void) | null = null;
  let unsubReset: (() => void) | null = null;

  let savedPolicy: RLPolicy | null = null;
  let draftMode: RLExecutionMode = 'shadow';
  let draftAlpha = '0.35';
  let draftOnlineLearning = false;
  let activeConfirmChecked = false;
  let policyFeedback = '';
  let policyError = '';

  let decisions: RLDecision[] = [];
  let expandedId = '';
  let loading = true;
  let loadError = '';

  const isDirty = (): boolean => {
    if (!savedPolicy) return false;
    const alphaNum = Number(draftAlpha);
    return (
      draftMode !== savedPolicy.execution_mode ||
      draftOnlineLearning !== savedPolicy.online_learning_enabled ||
      alphaNum !== savedPolicy.exploration_alpha
    );
  };

  const alphaValidationError = (): string => {
    if (!savedPolicy) return '';
    const trimmed = draftAlpha.trim();
    if (!trimmed) return 'Serving alpha is required.';
    const n = Number(trimmed);
    if (!Number.isFinite(n)) return 'Enter a numeric value.';
    if (n < savedPolicy.exploration_alpha_min || n > savedPolicy.exploration_alpha_max) {
      return `Must be between ${savedPolicy.exploration_alpha_min.toFixed(1)} and ${savedPolicy.exploration_alpha_max.toFixed(1)}.`;
    }
    return '';
  };

  const renderPolicyStrip = () => {
    const el = root?.querySelector<HTMLElement>('[data-rl-policy]');
    if (!el) return;
    if (loading && !savedPolicy) {
      el.innerHTML = skeleton(2);
      return;
    }
    if (loadError && !savedPolicy) {
      el.innerHTML = errorState(loadError, 'data-rl-retry');
      el.querySelector('[data-rl-retry]')?.addEventListener('click', () => void loadAll());
      return;
    }
    if (!savedPolicy) return;

    const dirty = isDirty();
    const alphaErr = alphaValidationError();
    const switchingToActive = draftMode === 'active' && savedPolicy.execution_mode !== 'active';
    const saveDisabled = !dirty || Boolean(alphaErr) || (switchingToActive && !activeConfirmChecked);

    el.innerHTML = `
      <div class="soc-card-head">
        <div>
          <h2 class="soc-card-title">Policy Control &amp; Guardrails</h2>
          <p class="soc-result-meta">
            ${escHtml(savedPolicy.policy_version)} (${escHtml(savedPolicy.policy_type)}) ·
            ${savedPolicy.artifact_loaded ? 'Artifact loaded' : 'Rule fallback'} ·
            Max lures/sess: ${savedPolicy.max_lures_per_session} ·
            Tarpit: ${savedPolicy.tarpit_min_ms}–${savedPolicy.tarpit_max_ms} ms
          </p>
        </div>
        <div class="soc-inline-actions">
          ${dirty ? badge('SUSPICIOUS', 'Unsaved changes') : badge(savedPolicy.execution_mode)}
        </div>
      </div>

      <div class="soc-form-grid">
        <div class="soc-field">
          <label>Execution Mode</label>
          <div class="soc-segmented" role="group" aria-label="RL execution mode">
            ${(['disabled', 'shadow', 'active'] as RLExecutionMode[])
              .map(
                (m) => `
              <button
                type="button"
                class="soc-seg-btn ${m === 'active' ? 'is-active-mode' : ''}"
                aria-pressed="${draftMode === m}"
                data-rl-mode="${m}"
              >${m}</button>`,
              )
              .join('')}
          </div>
        </div>

        <div class="soc-field">
          <label for="rl-alpha">Serving Exploration Alpha (${savedPolicy.exploration_alpha_min.toFixed(1)}–${savedPolicy.exploration_alpha_max.toFixed(1)})</label>
          <input
            id="rl-alpha"
            class="m-input mono"
            type="number"
            step="0.05"
            min="${savedPolicy.exploration_alpha_min}"
            max="${savedPolicy.exploration_alpha_max}"
            value="${escHtml(draftAlpha)}"
            aria-invalid="${Boolean(alphaErr)}"
            data-rl-alpha
          />
          <span class="soc-field-hint">Controls live <strong>serving</strong> UCB exploration (distinct from offline-training alpha 4.0).</span>
          <span class="soc-field-err" role="alert">${escHtml(alphaErr)}</span>
        </div>

        <div class="soc-field">
          <label class="m-check" style="min-height:44px">
            <input type="checkbox" ${draftOnlineLearning ? 'checked' : ''} data-rl-online />
            <span>Enable online learning updates</span>
          </label>
          <span class="soc-field-hint">Updates tenant bandit weights from live reward feedback.</span>
        </div>
      </div>

      ${
        switchingToActive
          ? `
        <div class="soc-warn-box" role="alert">
          <strong>Production change warning:</strong> Switching to <code>active</code> mode allows LinUCB v2 to modify live decoy responses (lure injection, depth expansion, and cross-service baiting) instead of logging shadow pass-through decisions.
          <label class="m-check" style="margin-top:8px">
            <input type="checkbox" ${activeConfirmChecked ? 'checked' : ''} data-rl-active-confirm />
            <span>I understand and want to enable active policy execution.</span>
          </label>
        </div>`
          : ''
      }

      <div class="soc-inline-actions">
        <button class="pill solid small" type="button" data-rl-save ${saveDisabled ? 'disabled' : ''}>Save Policy</button>
        <button class="soc-btn-sm" type="button" data-rl-reset ${dirty ? '' : 'disabled'}>Reset</button>
        <span class="soc-result-meta" aria-live="polite" data-rl-feedback>${escHtml(policyError || policyFeedback)}</span>
      </div>
    `;

    el.querySelectorAll<HTMLButtonElement>('[data-rl-mode]').forEach((btn) => {
      btn.addEventListener('click', () => {
        draftMode = (btn.dataset.rlMode as RLExecutionMode) || 'shadow';
        if (draftMode !== 'active') activeConfirmChecked = false;
        policyFeedback = '';
        policyError = '';
        renderPolicyStrip();
      });
    });

    el.querySelector<HTMLInputElement>('[data-rl-alpha]')?.addEventListener('input', (e) => {
      draftAlpha = (e.target as HTMLInputElement).value;
      policyFeedback = '';
      policyError = '';
      const errNode = el.querySelector('.soc-field-err');
      if (errNode) errNode.textContent = alphaValidationError();
      const saveBtn = el.querySelector<HTMLButtonElement>('[data-rl-save]');
      const resetBtn = el.querySelector<HTMLButtonElement>('[data-rl-reset]');
      const s2a = draftMode === 'active' && savedPolicy?.execution_mode !== 'active';
      if (saveBtn) saveBtn.disabled = !isDirty() || Boolean(alphaValidationError()) || (s2a && !activeConfirmChecked);
      if (resetBtn) resetBtn.disabled = !isDirty();
    });

    el.querySelector<HTMLInputElement>('[data-rl-online]')?.addEventListener('change', (e) => {
      draftOnlineLearning = (e.target as HTMLInputElement).checked;
      renderPolicyStrip();
    });

    el.querySelector<HTMLInputElement>('[data-rl-active-confirm]')?.addEventListener('change', (e) => {
      activeConfirmChecked = (e.target as HTMLInputElement).checked;
      renderPolicyStrip();
    });

    el.querySelector('[data-rl-reset]')?.addEventListener('click', () => {
      if (!savedPolicy) return;
      draftMode = savedPolicy.execution_mode;
      draftAlpha = String(savedPolicy.exploration_alpha);
      draftOnlineLearning = savedPolicy.online_learning_enabled;
      activeConfirmChecked = false;
      policyError = '';
      policyFeedback = 'Reverted unsaved changes.';
      renderPolicyStrip();
      deps.announce('RL policy form reset.');
    });

    el.querySelector('[data-rl-save]')?.addEventListener('click', async () => {
      if (!savedPolicy || saveDisabled) return;
      policyError = '';
      policyFeedback = 'Saving policy…';
      renderPolicyStrip();

      const res = await deps.store.api.patchRLPolicy({
        execution_mode: draftMode,
        exploration_alpha: Number(draftAlpha),
        online_learning_enabled: draftOnlineLearning,
      });
      if (!res.ok) {
        policyFeedback = '';
        policyError = `Save failed: ${res.message}`;
        renderPolicyStrip();
        deps.announce(`RL policy save failed: ${res.message}`);
        return;
      }
      savedPolicy = res.data;
      draftMode = res.data.execution_mode;
      draftAlpha = String(res.data.exploration_alpha);
      draftOnlineLearning = res.data.online_learning_enabled;
      activeConfirmChecked = false;
      policyError = '';
      policyFeedback = `Saved (${res.data.execution_mode}, serving alpha ${res.data.exploration_alpha}).`;
      renderPolicyStrip();
      deps.announce(`RL policy saved in ${res.data.execution_mode} mode.`);
    });
  };

  const renderBenchmarks = () => {
    const el = root?.querySelector<HTMLElement>('[data-rl-bench]');
    if (!el) return;
    el.innerHTML = `
      <div class="soc-card-head">
        <div>
          <h2 class="soc-card-title">Offline Policy Benchmark Comparison</h2>
          <p class="soc-result-meta">Offline benchmark — NOT live data · ${LINUCB_V2_OFFLINE_BENCHMARKS.episodes} evaluation episodes · Source: <code>${escHtml(LINUCB_V2_OFFLINE_BENCHMARKS.source)}</code></p>
        </div>
        <span class="soc-fig">FIG. 04</span>
      </div>
      <div class="soc-bench-grid">
        ${LINUCB_V2_OFFLINE_BENCHMARKS.metrics
          .map((metric) => {
            const rows = [
              { label: 'LinUCB v2', val: metric.values.linucbV2, cls: '' },
              { label: 'Rule Baseline', val: metric.values.ruleBaseline, cls: 'is-ink' },
              { label: 'Random', val: metric.values.random, cls: 'is-muted' },
            ];
            return `
              <div class="soc-bench-group">
                <div class="soc-bench-title">
                  <span>${escHtml(metric.label)}</span>
                  <span class="soc-time">${escHtml(metric.note)}</span>
                </div>
                ${rows
                  .map(
                    (r) => `
                  <div class="soc-bench-row">
                    <span>${escHtml(r.label)}</span>
                    <span class="soc-bar-track"><i class="soc-bar-fill ${r.cls}" style="transform:scaleX(${Math.min(1, r.val / metric.max).toFixed(3)})"></i></span>
                    <span class="soc-bar-val">${r.val}${escHtml(metric.unit === '%' ? '%' : ` ${metric.unit}`)}</span>
                  </div>`,
                  )
                  .join('')}
              </div>`;
          })
          .join('')}
      </div>
    `;
  };

  const renderDecisions = () => {
    const el = root?.querySelector<HTMLElement>('[data-rl-decisions]');
    if (!el) return;
    if (loading && !decisions.length) {
      el.innerHTML = skeleton(3);
      return;
    }
    if (!decisions.length) {
      el.innerHTML = emptyState('No RL decisions logged for this tenant yet.');
      return;
    }
    el.innerHTML = `
      <div class="soc-table-wrap">
        <table class="soc-table">
          <thead>
            <tr>
              <th>Timestamp</th>
              <th>Session</th>
              <th>Service</th>
              <th>Recommended</th>
              <th>Executed</th>
              <th>Conf.</th>
              <th>Guardrails</th>
              <th>Detail</th>
            </tr>
          </thead>
          <tbody>
            ${decisions
              .map((d) => {
                const isExpanded = expandedId === d.decision_id;
                const ineligibleCount = Object.keys(d.ineligible_reasons || {}).length;
                const modeLabel = d.execution_mode === 'shadow' ? 'shadow pass-through' : 'active execution';
                const scores = Object.entries(d.action_scores || {});
                const ineligible = Object.entries(d.ineligible_reasons || {});
                return `
                  <tr class="${isExpanded ? 'is-selected' : ''}">
                    <td class="mono soc-time">${escHtml(formatTimestamp(d.created_at))}</td>
                    <td class="mono">${escHtml(d.session_id)}</td>
                    <td>${serviceChip(d.service)}</td>
                    <td class="mono">${escHtml(d.recommended_action)}</td>
                    <td>
                      <div class="soc-inline-actions">
                        <span class="mono">${escHtml(d.executed_action)}</span>
                        ${badge(d.execution_mode, modeLabel)}
                      </div>
                    </td>
                    <td class="mono">${Math.round(d.confidence * 100)}%</td>
                    <td class="mono">${d.guardrail_override ? 'override · ' : ''}${ineligibleCount} masked</td>
                    <td>
                      <button
                        type="button"
                        class="soc-btn-sm"
                        aria-expanded="${isExpanded}"
                        data-rl-expand="${escHtml(d.decision_id)}"
                      >${isExpanded ? 'Hide' : 'Inspect'}</button>
                    </td>
                  </tr>
                  ${
                    isExpanded
                      ? `
                    <tr class="soc-expand-row">
                      <td colspan="8">
                        <div class="soc-expand-grid">
                          <div class="soc-field">
                            <span class="soc-kpi-label">Reasoning</span>
                            <p>${escHtml(d.reasoning)}</p>
                            ${d.guardrail_reason ? `<p class="soc-time">Guardrail: ${escHtml(d.guardrail_reason)}</p>` : ''}
                          </div>
                          <div class="soc-field">
                            <span class="soc-kpi-label">Action Scores</span>
                            ${
                              scores.length
                                ? `<div class="soc-bar-list">${scores
                                    .sort((a, b) => b[1] - a[1])
                                    .map(
                                      ([name, score]) => `
                                    <div class="soc-bar-row soc-score-row">
                                      <span class="soc-bar-label" title="${escHtml(name)}">${escHtml(name)}</span>
                                      <span class="soc-bar-track"><i class="soc-bar-fill" style="transform:scaleX(${Math.max(0.02, Math.min(1, score / 4)).toFixed(3)})"></i></span>
                                      <span class="soc-bar-val">${Number(score).toFixed(2)}</span>
                                    </div>`,
                                    )
                                    .join('')}</div>`
                                : '<span class="soc-time">Scores not emitted on live WS summary frame.</span>'
                            }
                            <span class="soc-kpi-label" style="margin-top:8px">Ineligible Reasons (${ineligible.length})</span>
                            ${
                              ineligible.length
                                ? `<div class="soc-incident-chips">${ineligible.map(([act, why]) => `<span class="soc-chip">${escHtml(act)}: ${escHtml(why)}</span>`).join('')}</div>`
                                : '<span class="soc-time">None masked.</span>'
                            }
                          </div>
                        </div>
                      </td>
                    </tr>`
                      : ''
                  }
                `;
              })
              .join('')}
          </tbody>
        </table>
      </div>
    `;

    el.querySelectorAll<HTMLButtonElement>('[data-rl-expand]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const id = btn.dataset.rlExpand || '';
        expandedId = expandedId === id ? '' : id;
        renderDecisions();
      });
    });
  };

  const loadAll = async () => {
    if (abortCtrl) abortCtrl.abort();
    abortCtrl = new AbortController();
    const sig = abortCtrl.signal;
    loading = true;
    loadError = '';
    renderPolicyStrip();
    renderDecisions();

    const [pRes, dRes] = await Promise.all([
      deps.store.api.getRLPolicy(sig),
      deps.store.api.listRLDecisions(sig),
    ]);
    if (sig.aborted) return;
    loading = false;
    if (!pRes.ok) {
      if (pRes.kind !== 'stale' && pRes.kind !== 'aborted') loadError = pRes.message;
    } else {
      savedPolicy = pRes.data;
      draftMode = pRes.data.execution_mode;
      draftAlpha = String(pRes.data.exploration_alpha);
      draftOnlineLearning = pRes.data.online_learning_enabled;
    }
    if (dRes.ok) decisions = dRes.data.slice(0, MAX_DECISIONS);
    renderPolicyStrip();
    renderDecisions();
  };

  return {
    mount(container: HTMLElement) {
      root = container;
      root.innerHTML = `
        ${viewHeader(
          'FIG. 04',
          'Disjoint LinUCB v2 Policy Engine',
          'Adaptive <em>deception</em>.',
          'Control live execution mode, serving exploration alpha, and audit per-session guardrail decisions.',
          '<button class="soc-btn-sm" type="button" data-rl-refresh>Refresh</button>',
        )}
        <section class="soc-card" data-rl-policy></section>
        <section class="soc-card soc-card-soft" data-rl-bench></section>
        <section class="soc-card">
          <div class="soc-card-head">
            <h2 class="soc-card-title">Decision &amp; Explainability Log</h2>
            <span class="soc-result-meta">Live prepends capped at ${MAX_DECISIONS}</span>
          </div>
          <div data-rl-decisions></div>
        </section>
      `;

      root.querySelector('[data-rl-refresh]')?.addEventListener('click', () => void loadAll());
      renderBenchmarks();

      unsubWs = deps.store.subscribeWs((ev) => {
        if (ev.type === 'rl.action_selected') {
          decisions = [ev.data, ...decisions.filter((d) => d.decision_id !== ev.data.decision_id)].slice(0, MAX_DECISIONS);
          renderDecisions();
        }
      });

      unsubReset = deps.store.subscribeTenantReset(() => {
        savedPolicy = null;
        decisions = [];
        expandedId = '';
        void loadAll();
      });

      void loadAll();
    },

    unmount() {
      if (abortCtrl) {
        abortCtrl.abort();
        abortCtrl = null;
      }
      unsubWs?.();
      unsubWs = null;
      unsubReset?.();
      unsubReset = null;
      root = null;
    },
  };
}

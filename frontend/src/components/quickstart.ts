import { SEND_DEMO_CONFIG } from '../config/landingData';
import { escHtml, prefersReducedMotion, qs } from '../utils/dom';
import type { CodeCardHandle } from './codeCard';

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

export function initQuickstartForm(codeCards: CodeCardHandle | CodeCardHandle[]) {
  const cards = Array.isArray(codeCards) ? codeCards : [codeCards];
  const syncEmail = (val: string) => cards.forEach((card) => card.setVar('email', val));
  const form = qs<HTMLFormElement>('.send-form');
  const input = qs<HTMLInputElement>('#alert-email');
  const errEl = qs<HTMLElement>('[data-err]');
  const submitBtn = qs<HTMLButtonElement>('[data-send-submit]');
  const toast = qs<HTMLElement>('[data-toast]');

  if (!form || !input || !errEl || !submitBtn || !toast) return;

  input.placeholder = SEND_DEMO_CONFIG.placeholder;

  let timers: number[] = [];
  let dismissTimer = 0;

  const clearTimers = () => {
    timers.forEach((id) => window.clearTimeout(id));
    timers = [];
    window.clearTimeout(dismissTimer);
  };

  input.addEventListener('input', () => {
    const val = input.value.trim();
    if (EMAIL_RE.test(val)) {
      syncEmail(val);
      errEl.textContent = '';
      input.removeAttribute('aria-invalid');
    } else {
      syncEmail('');
    }
  });

  const showToast = (email: string) => {
    clearTimers();
    const reduced = prefersReducedMotion();
    const suffix = Math.random().toString(36).slice(2, 6).toUpperCase();
    const incidentId = `inc_${suffix}`;

    toast.innerHTML = `
      <div class="toast-head">
        <b>${escHtml(SEND_DEMO_CONFIG.toastTitle)}</b>
        <button type="button" class="toast-x" aria-label="Dismiss timeline">&times;</button>
      </div>
      <p class="toast-to"><span>${escHtml(incidentId)}</span> &rarr; <em>${escHtml(email)}</em></p>
      <ol class="toast-steps">
        ${SEND_DEMO_CONFIG.timeline
          .map(
            (step) =>
              `<li data-step="${step.key}"><i class="mark" aria-hidden="true"></i><span class="lab">${escHtml(step.label)}</span><time>${escHtml(step.time)}</time></li>`,
          )
          .join('')}
      </ol>
      <p class="toast-done">${escHtml(SEND_DEMO_CONFIG.toastDone)}</p>
    `;

    toast.setAttribute('aria-hidden', 'false');
    toast.classList.remove('in', 'finished');
    void toast.offsetWidth;
    toast.classList.add('in');

    toast.querySelector('.toast-x')?.addEventListener('click', () => {
      clearTimers();
      toast.classList.remove('in');
      toast.setAttribute('aria-hidden', 'true');
    });

    const items = Array.from(toast.querySelectorAll<HTMLLIElement>('.toast-steps li'));
    if (reduced) {
      items.forEach((li) => li.classList.add('done'));
      toast.classList.add('finished');
    } else {
      SEND_DEMO_CONFIG.timeline.forEach((step, idx) => {
        const id = window.setTimeout(() => {
          items.forEach((li, j) => {
            li.classList.toggle('done', j < idx);
            li.classList.toggle('now', j === idx);
          });
          if (idx === items.length - 1) {
            const doneId = window.setTimeout(() => {
              items[idx]?.classList.remove('now');
              items[idx]?.classList.add('done');
              toast.classList.add('finished');
            }, 650);
            timers.push(doneId);
          }
        }, step.at);
        timers.push(id);
      });
    }

    dismissTimer = window.setTimeout(() => {
      toast.classList.remove('in');
      toast.setAttribute('aria-hidden', 'true');
    }, 12000);
  };

  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const email = input.value.trim();
    if (!EMAIL_RE.test(email)) {
      errEl.textContent = SEND_DEMO_CONFIG.invalid;
      input.setAttribute('aria-invalid', 'true');
      input.focus();
      return;
    }

    errEl.textContent = '';
    input.removeAttribute('aria-invalid');
    syncEmail(email);

    // Brief realistic loading state before showing the simulated kill-chain timeline
    const originalHtml = submitBtn.innerHTML;
    submitBtn.disabled = true;
    submitBtn.innerHTML = `<span class="spinner" aria-hidden="true"></span><span>Running&hellip;</span>`;
    window.setTimeout(() => {
      submitBtn.disabled = false;
      submitBtn.innerHTML = originalHtml;
      showToast(email);
    }, prefersReducedMotion() ? 0 : 420);
  });
}

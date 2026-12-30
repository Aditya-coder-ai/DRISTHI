import { CODE_CONFIG } from '../config/landingData';
import { copyToClipboard, escHtml } from '../utils/dom';

export interface CodeCardHandle {
  setVar: (name: string, value: string) => void;
}

const TOKEN_RE =
  /(#.*$|\/\/.*$)|("[^"\n]*"(?=\s*:))|("[^"\n]*"|'[^'\n]*')|(\b(?:import|from|const|await|new|curl|docker|python|compose|up|raise_for_status)\b)|(\s-[A-Za-z]\b|\s--[a-z-]+)|(\b[A-Za-z_]+(?=:))/g;

function highlight(code: string): string {
  return code
    .split('\n')
    .map((line) =>
      escHtml(line).replace(TOKEN_RE, (match, comment, jsonKey, str, kw, flag, key) => {
        if (comment) return `<span class="t-c">${match}</span>`;
        if (jsonKey) return `<span class="t-k">${match}</span>`;
        if (str) return `<span class="t-s">${match}</span>`;
        if (kw) return `<span class="t-kw">${match}</span>`;
        if (flag) return `<span class="t-f">${match}</span>`;
        if (key) return `<span class="t-k">${match}</span>`;
        return match;
      }),
    )
    .map((line, i) => `<span class="ln" data-n="${i + 1}">${line || ' '}</span>`)
    .join('');
}

export function initCodeCard(container: HTMLElement | null, idPrefix: string): CodeCardHandle {
  if (!container) return { setVar() {} };

  const snippets = CODE_CONFIG.snippets;
  const vars: Record<string, string> = { email: CODE_CONFIG.defaultEmail };
  let active = 0;

  // Bind to build-time pre-rendered HTML if present; otherwise render fallback markup
  const hasPrerendered = Boolean(container.querySelector('.code-body code') && container.querySelector('[role="tab"]'));
  if (!hasPrerendered) {
    container.innerHTML = `
      <div class="code-bar">
        <div class="tabs" role="tablist" aria-label="Code language">
          ${snippets
            .map(
              (s, i) =>
                `<button role="tab" type="button" id="${idPrefix}-tab-${s.id}" aria-controls="${idPrefix}-panel" aria-selected="${i === 0}" tabindex="${i === 0 ? 0 : -1}" data-tab-index="${i}">${escHtml(s.label)}</button>`,
            )
            .join('')}
        </div>
        <button class="copy" type="button" aria-label="Copy code to clipboard">
          <span class="copy-i" aria-hidden="true"></span>
          <span class="copy-t">Copy</span>
        </button>
      </div>
      <div class="code-body" role="tabpanel" id="${idPrefix}-panel" aria-labelledby="${idPrefix}-tab-${snippets[0].id}" tabindex="0">
        <pre><code></code></pre>
      </div>
      <div class="code-foot">
        <i class="ok" aria-hidden="true"></i>
        <span>${escHtml(CODE_CONFIG.status)}</span>
      </div>
    `;
  }

  const codeEl = container.querySelector('code');
  const panelEl = container.querySelector('.code-body');
  const tabs = Array.from(container.querySelectorAll<HTMLButtonElement>('[role="tab"]'));
  const copyBtn = container.querySelector<HTMLButtonElement>('.copy');
  const copyLabel = container.querySelector<HTMLElement>('.copy-t');

  const currentCode = () =>
    snippets[active].code.replace(/\{\{(\w+)\}\}/g, (_, key: string) => vars[key] ?? '');

  const render = () => {
    if (codeEl) codeEl.innerHTML = highlight(currentCode());
  };

  const selectTab = (idx: number, focus = false) => {
    active = idx;
    tabs.forEach((btn, i) => {
      btn.setAttribute('aria-selected', String(i === idx));
      btn.tabIndex = i === idx ? 0 : -1;
    });
    panelEl?.setAttribute('aria-labelledby', tabs[idx].id);
    render();
    if (focus) tabs[idx].focus();
  };

  tabs.forEach((btn, i) => {
    btn.addEventListener('click', () => selectTab(i));
    btn.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowRight') {
        e.preventDefault();
        selectTab((i + 1) % tabs.length, true);
      } else if (e.key === 'ArrowLeft') {
        e.preventDefault();
        selectTab((i - 1 + tabs.length) % tabs.length, true);
      }
    });
  });

  let copyTimer = 0;
  copyBtn?.addEventListener('click', async () => {
    const ok = await copyToClipboard(currentCode());
    copyBtn.classList.toggle('done', ok);
    if (copyLabel) copyLabel.textContent = ok ? 'Copied' : 'Press Ctrl+C';
    window.clearTimeout(copyTimer);
    copyTimer = window.setTimeout(() => {
      copyBtn.classList.remove('done');
      if (copyLabel) copyLabel.textContent = 'Copy';
    }, 1800);
  });

  if (!hasPrerendered) {
    render();
  }

  return {
    setVar(name: string, value: string) {
      vars[name] = value || CODE_CONFIG.defaultEmail;
      render();
    },
  };
}

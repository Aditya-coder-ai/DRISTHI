/**
 * Ephemeral in-memory secret vault for one-time minted credentials
 * (EDL feed tokens, write-only ingest tokens, persona bundle secrets, honeytokens).
 *
 * Honest security note: JavaScript strings are immutable and cannot be cryptographically
 * zeroed in place. This vault performs best-effort hygiene: raw values stay exclusively
 * in a private module closure (never in shared view state, caches, sessionStorage, URLs,
 * or console logs). On reveal-dismiss, modal close, view unmount, or tenant switch, all
 * references are dropped, bound DOM node text is cleared, and tracked Blob URLs are revoked.
 */

interface VaultEntry {
  raw: string;
  masked: string;
  revealedOnce: boolean;
  boundNodes: Set<HTMLElement>;
  blobUrls: Set<string>;
}

export interface SecretHandle {
  readonly id: string;
  readonly masked: string;
}

class EphemeralSecretVault {
  private readonly entries = new Map<string, VaultEntry>();
  private seq = 0;

  store(rawSecret: string, maskedLabel: string): SecretHandle {
    this.seq += 1;
    const id = `vault-${Date.now()}-${this.seq}`;
    this.entries.set(id, {
      raw: rawSecret,
      masked: maskedLabel,
      revealedOnce: false,
      boundNodes: new Set(),
      blobUrls: new Set(),
    });
    return { id, masked: maskedLabel };
  }

  has(id: string): boolean {
    const entry = this.entries.get(id);
    return Boolean(entry && entry.raw);
  }

  canRevealOnce(id: string): boolean {
    const entry = this.entries.get(id);
    return Boolean(entry && entry.raw && !entry.revealedOnce);
  }

  bindElement(id: string, el: HTMLElement | null): void {
    if (!el) return;
    const entry = this.entries.get(id);
    if (!entry) return;
    entry.boundNodes.add(el);
    el.textContent = entry.masked;
  }

  revealOnce(id: string, el?: HTMLElement | null): string {
    const entry = this.entries.get(id);
    if (!entry || !entry.raw || entry.revealedOnce) return '';
    entry.revealedOnce = true;
    const val = entry.raw;
    if (el) {
      entry.boundNodes.add(el);
      el.textContent = val;
    }
    return val;
  }

  hideDom(id: string): void {
    const entry = this.entries.get(id);
    if (!entry) return;
    entry.boundNodes.forEach((node) => {
      node.textContent = entry.masked;
    });
  }

  async copySecret(id: string, copyFn: (text: string) => Promise<boolean>): Promise<boolean> {
    const entry = this.entries.get(id);
    if (!entry || !entry.raw) return false;
    return copyFn(entry.raw);
  }

  registerBlobUrl(id: string, url: string): void {
    const entry = this.entries.get(id);
    if (!entry) {
      try {
        URL.revokeObjectURL(url);
      } catch {
        // Ignore revoke errors.
      }
      return;
    }
    entry.blobUrls.add(url);
  }

  downloadText(id: string, filename: string, contents: string, mime = 'text/yaml;charset=utf-8'): boolean {
    if (typeof Blob === 'undefined' || typeof URL === 'undefined' || typeof URL.createObjectURL !== 'function') {
      return false;
    }
    const blob = new Blob([contents], { type: mime });
    const url = URL.createObjectURL(blob);
    this.registerBlobUrl(id, url);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    try {
      URL.revokeObjectURL(url);
    } catch {
      // Ignore revoke errors.
    }
    const entry = this.entries.get(id);
    entry?.blobUrls.delete(url);
    return true;
  }

  clear(id: string): void {
    const entry = this.entries.get(id);
    if (!entry) return;
    entry.raw = '';
    entry.revealedOnce = true;
    entry.boundNodes.forEach((node) => {
      node.textContent = '';
    });
    entry.boundNodes.clear();
    entry.blobUrls.forEach((url) => {
      try {
        URL.revokeObjectURL(url);
      } catch {
        // Ignore revoke errors.
      }
    });
    entry.blobUrls.clear();
    this.entries.delete(id);
  }

  clearAll(): void {
    for (const id of [...this.entries.keys()]) {
      this.clear(id);
    }
  }
}

export const secretVault = new EphemeralSecretVault();

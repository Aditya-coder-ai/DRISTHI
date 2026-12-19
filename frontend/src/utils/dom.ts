export const escHtml = (s: string): string =>
  s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');

export const mdInline = (s: string): string =>
  escHtml(s).replace(/\*([^*]+)\*/g, '<em>$1</em>').replace(/\n/g, '<br />');

export const prefersReducedMotion = (): boolean =>
  window.matchMedia('(prefers-reduced-motion: reduce)').matches;

export function qs<T extends Element>(selector: string, root: ParentNode = document): T | null {
  return root.querySelector<T>(selector);
}

/* 11x6 pixel eye / iris glyph ("DRISHTI" = sight/vision) matching Wingspan's dot-matrix mark */
const EYE_MATRIX = [
  '...XXXXX...',
  '.XX.....XX.',
  'X...XXX...X',
  'X...XXX...X',
  '.XX.....XX.',
  '...XXXXX...',
];

export function renderEyeGlyph(width = 22): string {
  const cell = width / 11;
  let rects = '';
  EYE_MATRIX.forEach((row, r) => {
    [...row].forEach((ch, c) => {
      if (ch === 'X') {
        rects += `<rect x="${(c * cell).toFixed(2)}" y="${(r * cell).toFixed(2)}" width="${(cell * 0.86).toFixed(2)}" height="${(cell * 0.86).toFixed(2)}" rx="${(cell * 0.14).toFixed(2)}"/>`;
      }
    });
  });
  return `<svg width="${width}" height="${(cell * 6).toFixed(1)}" viewBox="0 0 ${width} ${(cell * 6).toFixed(1)}" fill="currentColor" aria-hidden="true">${rects}</svg>`;
}

export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const area = document.createElement('textarea');
    area.value = text;
    area.style.cssText = 'position:fixed;opacity:0;pointer-events:none';
    document.body.appendChild(area);
    area.select();
    let ok = false;
    try {
      ok = document.execCommand('copy');
    } catch {
      ok = false;
    }
    area.remove();
    return ok;
  }
}

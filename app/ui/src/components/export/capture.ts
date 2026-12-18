// A screenshot of the visible tab (DESIGN §12.3; S17, ADR 022). The page is prepared for the
// picture, Rust takes the web view's snapshot of the tab's area (`export_capture`), and the page
// is put back:
//
// - a stamp in the corner with the date, the tab, the network's name and "Lagtrail";
// - with "hide addresses", every IP and MAC address in the page's text and inputs is replaced
//   (charts redraw with masked names through `useCaptureStore`), and so is all text inside an
//   element marked `data-mask="wifi-name"` (a Wi-Fi network name has no shape to find; S20).
import { MASKS, maskIdentifiers } from './mask';

/** What the stamp says. */
export interface Stamp {
  title: string;
  network: string | null;
}

/** Undoes what `prepare` changed. */
type Restore = () => void;

/** Replaces addresses in the text and inputs under `root`. */
export function maskPage(root: HTMLElement): Restore {
  const changed: { node: Text; original: string; masked: string }[] = [];
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  for (let node = walker.nextNode() as Text | null; node; node = walker.nextNode() as Text | null) {
    const original = node.data;
    const masked = node.parentElement?.closest('[data-mask="wifi-name"]')
      ? MASKS.wifiName
      : maskIdentifiers(original);
    if (masked !== original) {
      node.data = masked;
      changed.push({ node, original, masked });
    }
  }
  const inputs: { input: HTMLInputElement | HTMLTextAreaElement; original: string }[] = [];
  for (const input of root.querySelectorAll<HTMLInputElement | HTMLTextAreaElement>(
    'input, textarea',
  )) {
    const masked = maskIdentifiers(input.value);
    if (masked !== input.value) {
      inputs.push({ input, original: input.value });
      input.value = masked;
    }
  }
  return () => {
    // Only what still shows the mask: React may have redrawn a node meanwhile.
    for (const { node, original, masked } of changed)
      if (node.data === masked) node.data = original;
    for (const { input, original } of inputs) input.value = original;
  };
}

/** Puts the stamp in the bottom right corner of `rect` (the visible part of the tab), above the
 *  content, so it is in the picture wherever the tab is scrolled. */
export function addStamp(rect: CaptureRect, stamp: Stamp): Restore {
  const banner = document.createElement('div');
  banner.setAttribute('data-capture-stamp', '');
  banner.style.cssText =
    'position:fixed;z-index:10000;display:flex;flex-direction:column;align-items:flex-end;' +
    'gap:2px;padding:6px 10px;border-radius:6px;font-size:12px;font-weight:600;' +
    'pointer-events:none;opacity:0.92;' +
    'background:var(--mantine-color-body);color:var(--mantine-color-dimmed);' +
    'border:1px solid var(--mantine-color-default-border)';
  banner.style.right = `${window.innerWidth - (rect.x + rect.width) + 12}px`;
  banner.style.bottom = `${window.innerHeight - (rect.y + rect.height) + 12}px`;
  for (const line of [stamp.title, stamp.network]) {
    if (!line) continue;
    const span = document.createElement('span');
    span.textContent = line;
    banner.append(span);
  }
  document.body.append(banner);
  return () => banner.remove();
}

/** A part of the window in CSS pixels from its top left corner. */
export interface CaptureRect {
  x: number;
  y: number;
  width: number;
  height: number;
}

/** The visible part of `element`, in CSS pixels from the window's top left corner. */
export function visibleRect(element: HTMLElement): CaptureRect {
  const r = element.getBoundingClientRect();
  const x = Math.max(0, r.left);
  const y = Math.max(0, r.top);
  const right = Math.min(window.innerWidth, r.right);
  const bottom = Math.min(window.innerHeight, r.bottom);
  return { x, y, width: Math.max(1, right - x), height: Math.max(1, bottom - y) };
}

/** Two animation frames: what was changed has been drawn (charts update lazily). */
export function nextPaint(): Promise<void> {
  return new Promise((resolve) => {
    requestAnimationFrame(() => requestAnimationFrame(() => setTimeout(resolve, 50)));
  });
}

// SPIKE (S04, risk R6): ECharts benchmark page. Not product code and not a tab: a separate
// Vite entry (`app/ui/spikes/charts-bench.html`), built only with LAGTRAIL_SPIKES=1.
//
// In a browser (`npm run dev`, then /spikes/charts-bench.html) it runs on a button click and
// offers the results for download. In the app (`--spike=charts-bench`) it runs by itself,
// writes results.json, results.md and the exported images through `spike_bench_write`
// and quits. Hard-coded English labels: a developer tool, exempt from translations.
import { invoke, isTauri } from '@tauri-apps/api/core';
import { BarChart, HeatmapChart, LineChart, ScatterChart } from 'echarts/charts';
import {
  DataZoomComponent,
  GridComponent,
  LegendComponent,
  MarkAreaComponent,
  TooltipComponent,
  VisualMapComponent,
} from 'echarts/components';
import * as echarts from 'echarts/core';
import { CanvasRenderer, SVGRenderer } from 'echarts/renderers';
import {
  type BenchEnvironment,
  type BenchResults,
  type ScenarioResult,
  type Timing,
  toMarkdown,
} from './report';
import { type Scenario, prepareData, scenarios } from './scenarios';

echarts.use([
  LineChart,
  HeatmapChart,
  BarChart,
  ScatterChart,
  GridComponent,
  DataZoomComponent,
  VisualMapComponent,
  // The Monitors tab's options (S16).
  LegendComponent,
  TooltipComponent,
  MarkAreaComponent,
  CanvasRenderer,
  SVGRenderer,
]);

const WIDTH = 1200;
const HEIGHT = 480;
const RENDER_TIMEOUT_MS = 180_000;
// In the app, `--bench-params=…` arrives as a global set by an initialization script.
const params = new URLSearchParams(
  location.search || (window as { __BENCH_PARAMS__?: string }).__BENCH_PARAMS__ || '',
);
/** `flush=0` measures until ECharts paints on its own animation frame (no `zr.flush()`). */
const flush = params.get('flush') !== '0';
/** `dpr=2` renders the canvas as on a Retina display, whatever screen the window is on. */
const dpr = params.has('dpr') ? Number(params.get('dpr')) : undefined;

const $ = <T extends HTMLElement>(tag: string, style = '', text = ''): T => {
  const el = document.createElement(tag) as T;
  el.style.cssText = style;
  el.textContent = text;
  return el;
};

const page = $('div', 'font: 13px system-ui, sans-serif; padding: 12px; color: #222');
const title = $('h1', 'font-size: 16px; margin: 0 0 8px', 'SPIKE (S04): ECharts benchmark');
const status = $('div', 'margin: 4px 0 8px; min-height: 1.4em', 'Ready.');
const runButton = $<HTMLButtonElement>('button', 'margin-right: 8px', 'Run benchmark');
const chartEl = $('div', `width: ${WIDTH}px; height: ${HEIGHT}px; border: 1px solid #ddd`);
const svgEl = $(
  'div',
  `width: ${WIDTH}px; height: ${HEIGHT}px; position: absolute; left: -10000px; top: 0`,
);
const links = $('div', 'margin: 8px 0');
const output = $('pre', 'white-space: pre-wrap; font-size: 11px');
page.append(title, runButton, status, chartEl, links, output);
document.body.style.margin = '0';
document.body.append(page, svgEl);

const nextFrame = () => new Promise<number>((resolve) => requestAnimationFrame(resolve));

/**
 * Animation frames per second with nothing to draw. WebViews throttle `requestAnimationFrame`
 * in hidden or occluded windows; frame timings from such a run are meaningless.
 */
async function idleFps(durationMs = 1000): Promise<number> {
  const t0 = performance.now();
  let frames = 0;
  const deadline = new Promise<void>((resolve) => setTimeout(resolve, durationMs + 500));
  const counting = new Promise<void>((resolve) => {
    const tick = () => {
      frames++;
      if (performance.now() - t0 < durationMs) requestAnimationFrame(tick);
      else resolve();
    };
    requestAnimationFrame(tick);
  });
  await Promise.race([counting, deadline]);
  return Math.round((frames * 1000) / Math.max(durationMs, performance.now() - t0));
}
const progress: string[] = [];
const setStatus = (text: string) => {
  status.textContent = text;
  // The app prints title changes to stderr: progress without IPC (see charts_bench.rs).
  document.title = `SPIKE: chart benchmark: ${text}`;
  console.info(`[charts-bench] ${text}`);
  if (isTauri()) {
    // The last lines show where a run stalled (useful on CI, where nobody sees the window).
    progress.push(`${new Date().toISOString()} ${text}`);
    void writeFile('progress.log', new TextEncoder().encode(progress.join('\n') + '\n')).catch(
      () => {},
    );
  }
};

/** Runs `act` and resolves at ECharts' `finished` event and at the frame after it. */
function timed(chart: echarts.ECharts, act: () => void): Promise<Timing> {
  return new Promise((resolve, reject) => {
    const t0 = performance.now();
    const timeout = setTimeout(() => {
      chart.off('finished', onFinished);
      reject(new Error(`no 'finished' event within ${RENDER_TIMEOUT_MS / 1000} s`));
    }, RENDER_TIMEOUT_MS);
    function onFinished() {
      chart.off('finished', onFinished);
      const finished = performance.now() - t0;
      requestAnimationFrame(() => {
        clearTimeout(timeout);
        resolve({ finished, frame: performance.now() - t0 });
      });
    }
    chart.on('finished', onFinished);
    act();
    // Paint now instead of at the next animation frame, so `finished` measures the work
    // and not the wait for a frame (progressive series still finish over later frames).
    if (flush) chart.getZr().flush();
  });
}

function detectEnvironment(fps: number): BenchEnvironment {
  const ua = navigator.userAgent;
  const engine = /Edg\//.test(ua)
    ? 'WebView2 (Chromium)'
    : /Chrome\//.test(ua)
      ? 'Chromium'
      : /Linux/.test(ua)
        ? 'WebKitGTK'
        : /Macintosh/.test(ua)
          ? 'WKWebView (macOS)'
          : 'unknown';
  return {
    userAgent: ua,
    platform: navigator.platform,
    devicePixelRatio: dpr ?? window.devicePixelRatio,
    viewport: `${window.innerWidth}×${window.innerHeight}`,
    hardwareConcurrency: navigator.hardwareConcurrency ?? 0,
    echartsVersion: echarts.version,
    inTauri: isTauri(),
    params: params.toString(),
    visibility: document.visibilityState,
    idleFps: fps,
    label: params.get('label') ?? (isTauri() ? engine : `${engine}, plain browser`),
  };
}

const dataUrlBytes = (url: string) => Math.floor(((url.length - url.indexOf(',') - 1) * 3) / 4);

function dataUrlToBytes(url: string): Uint8Array {
  const bin = atob(url.slice(url.indexOf(',') + 1));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

const files: { name: string; bytes: Uint8Array }[] = [];

async function runScenario(s: Scenario, repeatsOverride?: number): Promise<ScenarioResult> {
  const result: ScenarioResult = {
    id: s.id,
    description: s.description,
    points: s.points,
    renders: [],
    zoom: [],
    exports: [],
  };
  const repeats = repeatsOverride ?? s.repeats;
  let chart: echarts.ECharts | undefined;
  try {
    for (let i = 0; i < repeats; i++) {
      chart?.dispose();
      await nextFrame();
      chart = echarts.init(chartEl, null, {
        renderer: 'canvas',
        width: WIDTH,
        height: HEIGHT,
        devicePixelRatio: dpr,
      });
      const option = s.option(); // built outside the timing
      setStatus(`${s.id}: render ${i + 1}/${repeats}`);
      result.renders.push(await timed(chart, () => chart!.setOption(option)));
    }
    const c = chart!;
    if (s.zoom) {
      const steps: [string, number, number][] = [
        ['20%', 40, 60],
        ['2%', 49, 51],
        ['0.2%', 49.9, 50.1],
        ['out', 0, 100],
      ];
      for (const [label, start, end] of steps) {
        setStatus(`${s.id}: zoom ${label}`);
        const timing = await timed(c, () => c.dispatchAction({ type: 'dataZoom', start, end }));
        result.zoom.push({ label, timing });
      }
      setStatus(`${s.id}: pan`);
      const pan: number[] = [];
      for (let step = 0; step < 30; step++) {
        const t = await timed(c, () =>
          c.dispatchAction({ type: 'dataZoom', start: 20 + step, end: 30 + step }),
        );
        pan.push(t.finished);
      }
      const sorted = [...pan].sort((a, b) => a - b);
      result.pan = {
        steps: pan.length,
        mean: pan.reduce((a, b) => a + b, 0) / pan.length,
        p95: sorted[Math.ceil(0.95 * sorted.length) - 1]!,
        max: sorted[sorted.length - 1]!,
      };
      await timed(c, () => c.dispatchAction({ type: 'dataZoom', start: 0, end: 100 }));
    }
    if (s.exports.includes('png')) {
      setStatus(`${s.id}: PNG export`);
      const t0 = performance.now();
      const url = c.getDataURL({ type: 'png', pixelRatio: 2, backgroundColor: '#fff' });
      result.exports.push({ format: 'png', ms: performance.now() - t0, bytes: dataUrlBytes(url) });
      files.push({ name: `${s.id}.png`, bytes: dataUrlToBytes(url) });
    }
    if (s.exports.includes('svg')) {
      setStatus(`${s.id}: SVG export`);
      const svgChart = echarts.init(svgEl, null, { renderer: 'svg', width: WIDTH, height: HEIGHT });
      const option = s.option();
      const t0 = performance.now();
      await timed(svgChart, () => svgChart.setOption(option));
      const svg = svgChart.renderToSVGString();
      result.exports.push({ format: 'svg', ms: performance.now() - t0, bytes: svg.length });
      files.push({ name: `${s.id}.svg`, bytes: new TextEncoder().encode(svg) });
      svgChart.dispose();
    }
  } catch (e) {
    result.error = e instanceof Error ? e.message : String(e);
  } finally {
    chart?.dispose();
  }
  return result;
}

async function writeFile(name: string, bytes: Uint8Array) {
  await invoke('spike_bench_write', bytes, { headers: { 'x-file-name': name } });
}

async function run(): Promise<BenchResults> {
  runButton.disabled = true;
  const t0 = performance.now();
  const startedAt = new Date().toISOString();
  let fps = await idleFps();
  for (let wait = 0; fps < 30 && wait < 10; wait++) {
    setStatus(`Window not visible or throttled (${fps} fps idle); waiting…`);
    fps = await idleFps();
  }
  setStatus('Generating synthetic data…');
  await nextFrame();
  const data = prepareData();
  const only = params.get('only')?.split(',');
  const repeats = params.has('repeats') ? Number(params.get('repeats')) : undefined;
  const list = scenarios(data).filter((s) => !only || only.includes(s.id));
  const results: ScenarioResult[] = [];
  for (const s of list) {
    results.push(await runScenario(s, repeats));
    output.textContent = JSON.stringify(results.at(-1), null, 1);
  }
  const bench: BenchResults = {
    spike: 'S04 charts',
    schema: 1,
    startedAt,
    totalMs: performance.now() - t0,
    environment: detectEnvironment(fps),
    dataMs: data.ms,
    scenarios: results,
  };
  output.textContent = toMarkdown(bench);
  setStatus(`Done in ${(bench.totalMs / 1000).toFixed(1)} s.`);
  runButton.disabled = false;
  return bench;
}

function offerDownloads(bench: BenchResults) {
  links.replaceChildren();
  const all = [
    { name: 'results.json', bytes: new TextEncoder().encode(JSON.stringify(bench, null, 1)) },
    { name: 'results.md', bytes: new TextEncoder().encode(toMarkdown(bench)) },
    ...files,
  ];
  for (const f of all) {
    const a = $<HTMLAnchorElement>('a', 'margin-right: 12px', f.name);
    a.href = URL.createObjectURL(new Blob([f.bytes as BlobPart]));
    a.download = f.name;
    links.append(a);
  }
}

async function runInApp() {
  try {
    const bench = await run();
    const enc = new TextEncoder();
    await writeFile('results.json', enc.encode(JSON.stringify(bench, null, 1)));
    await writeFile('results.md', enc.encode(toMarkdown(bench)));
    for (const f of files) await writeFile(f.name, f.bytes);
    const failed = bench.scenarios.some((s) => s.error);
    await invoke('spike_bench_exit', { code: failed ? 1 : 0 });
  } catch (e) {
    const message = e instanceof Error ? `${e.message}\n${e.stack}` : String(e);
    setStatus(`Failed: ${message}`);
    await writeFile('error.txt', new TextEncoder().encode(message)).catch(() => {});
    await invoke('spike_bench_exit', { code: 1 });
  }
}

runButton.addEventListener('click', () => {
  files.length = 0;
  void run().then(offerDownloads);
});

if (isTauri()) {
  // Give the window a moment to appear and settle before measuring.
  setTimeout(() => void runInApp(), 1500);
}

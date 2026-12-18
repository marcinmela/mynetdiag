/// <reference types="vitest/config" />
import path from 'node:path';
import react from '@vitejs/plugin-react';
import { defineConfig, normalizePath } from 'vite';

const uiRoot = import.meta.dirname;
const repoRoot = path.resolve(uiRoot, '../..');

// S04 spike pages (docs/adr/006-charts-and-timer-limits.md): only in builds made with
// LAGTRAIL_SPIKES=1, never in a normal build. `npm run dev` serves them anyway.
const spikeEntries: Record<string, string> = process.env.LAGTRAIL_SPIKES
  ? { 'charts-bench': path.join(uiRoot, 'spikes/charts-bench.html') }
  : {};

// https://v2.tauri.app/start/frontend/vite/
export default defineConfig({
  root: uiRoot,
  plugins: [react()],
  resolve: {
    alias: {
      // Shared translation files (bundled copy used in tests and in a plain browser).
      // Forward slashes also on Windows: import.meta.glob expands this alias.
      '@locales': normalizePath(path.join(repoRoot, 'locales')),
    },
  },
  clearScreen: false,
  server: {
    port: 1420,
    strictPort: true,
    fs: { allow: [repoRoot] },
    watch: { ignored: ['**/app/src-tauri/**', '**/target/**'] },
  },
  envPrefix: ['VITE_', 'TAURI_ENV_*'],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    target: 'safari15',
    rollupOptions: {
      input: { main: path.join(uiRoot, 'index.html'), ...spikeEntries },
    },
  },
  test: {
    environment: 'jsdom',
    setupFiles: ['./src/test/setup.ts'],
    include: ['src/**/*.test.{ts,tsx}'],
    // `npm run test:coverage` only (ADR 024): every source file counts, also one no test loads.
    coverage: {
      provider: 'v8',
      include: ['src/**/*.{ts,tsx}'],
      exclude: ['src/**/*.test.{ts,tsx}', 'src/test/**', 'src/spikes/**', 'src/**/*.d.ts'],
      reporter: ['text-summary', ['text', { file: 'summary.txt' }], 'lcov', 'html'],
      reportsDirectory: path.join(repoRoot, 'target/coverage/ui'),
    },
  },
});

/// <reference types="vitest/config" />
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Same policy as vercel.json; applied to `vite preview` so the production
// build is previewed under the headers it will be deployed with.
const CSP =
  "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
  "img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; " +
  "base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

// Static build only: no server, no external requests, no analytics.
export default defineConfig({
  plugins: [react()],
  build: {
    sourcemap: false,
  },
  preview: {
    headers: {
      'Content-Security-Policy': CSP,
      'X-Robots-Tag': 'noindex, nofollow, noarchive',
      'Referrer-Policy': 'no-referrer',
    },
  },
  test: {
    environment: 'jsdom',
    include: ['src/**/*.test.{ts,tsx}'],
  },
});

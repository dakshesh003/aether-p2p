import { defineConfig } from 'vite';
import fs from 'node:fs';
import path from 'node:path';

function copyHostingHeadersPlugin() {
  return {
    name: 'copy-hosting-headers',
    closeBundle() {
      const root = process.cwd();
      const dist = path.join(root, 'dist');
      for (const file of ['_headers', 'vercel.json']) {
        const src = path.join(root, file);
        if (fs.existsSync(src) && fs.existsSync(dist)) {
          fs.copyFileSync(src, path.join(dist, file));
        }
      }
    }
  };
}

export default defineConfig({
  base: './',
  publicDir: 'public',
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    assetsInlineLimit: 0,
    rollupOptions: {
      output: {
        codeSplitting: false
      }
    }
  },
  plugins: [copyHostingHeadersPlugin()]
});

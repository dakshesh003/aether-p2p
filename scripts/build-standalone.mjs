import fs from 'node:fs';
import path from 'node:path';

const rootDir = path.resolve(import.meta.dirname, '..');
const distDir = path.join(rootDir, 'dist');
const outDir = path.join(rootDir, 'dist-ipfs');
const outPath = path.join(outDir, 'aether-vault-standalone.html');

export function buildStandaloneHtml() {
  const indexPath = path.join(distDir, 'index.html');
  if (!fs.existsSync(indexPath)) {
    throw new Error('dist/index.html missing. Run "npm run build" first.');
  }

  let html = fs.readFileSync(indexPath, 'utf8');

  html = html.replace(
    /<link[^>]*rel=["']stylesheet["'][^>]*href=["']([^"']+)["'][^>]*>/gi,
    (_m, href) => {
      const cssFile = path.resolve(distDir, href);
      const css = fs.readFileSync(cssFile, 'utf8').replace(/<\/style>/gi, '<\\/style>');
      return `<style>\n${css}\n</style>`;
    }
  );

  html = html.replace(
    /<script([^>]*)src=["']([^"']+)["']([^>]*)><\/script>/gi,
    (_m, pre, src, post) => {
      const jsFile = path.resolve(distDir, src);
      const js = fs.readFileSync(jsFile, 'utf8').replace(/<\/script>/gi, '<\\/script>');
      const isModule = /type=["']module["']/i.test(pre + post);
      return `<script${isModule ? ' type="module"' : ''}>\n${js}\n</script>`;
    }
  );

  html = html.replace(/<link[^>]*rel=["'](?:manifest|modulepreload)["'][^>]*>\s*/gi, '');

  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(outPath, html);
  return outPath;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  console.log(buildStandaloneHtml());
}

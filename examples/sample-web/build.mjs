// Builds the sample app with esbuild.
//
//   node build.mjs           writes the static app to dist/
//   node build.mjs --serve   serves the app on http://localhost:3001 and
//                            builds it again after each change
//
// The redirect URI of the dev client is http://localhost:3001/callback, thus
// the dev server must use port 3001.

import { cpSync, rmSync } from 'node:fs';
import * as esbuild from 'esbuild';

const serve = process.argv.includes('--serve');

const options = {
  entryPoints: ['src/main.js'],
  bundle: true,
  format: 'esm',
  target: 'es2022',
  sourcemap: true,
  logLevel: 'info',
};

if (serve) {
  const ctx = await esbuild.context({ ...options, outfile: 'public/app.js' });
  await ctx.watch();
  // Unknown paths, for example /callback, get index.html.
  await ctx.serve({ servedir: 'public', port: 3001, fallback: 'public/index.html' });
  console.log('Sample app: http://localhost:3001');
} else {
  rmSync('dist', { recursive: true, force: true });
  cpSync('public', 'dist', { recursive: true, filter: (src) => !/app\.js(\.map)?$/.test(src) });
  await esbuild.build({ ...options, outfile: 'dist/app.js', minify: true });
}

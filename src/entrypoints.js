/**
 * entrypoints.js
 * Discovers reachable JavaScript entry points from manifest.json,
 * HTML pages (<script src>), and static JS module/script imports.
 */

import * as walk from 'acorn-walk';

/**
 * Normalize a relative extension path using forward slashes without leading ./ or /.
 */
export function normalizeExtPath(p) {
  if (!p || typeof p !== 'string') return '';
  const cleaned = p.replace(/\\/g, '/').replace(/^\/+/, '');
  const parts = [];
  for (const seg of cleaned.split('/')) {
    if (!seg || seg === '.') continue;
    if (seg === '..') {
      parts.pop();
    } else {
      parts.push(seg);
    }
  }
  return parts.join('/');
}

/**
 * Resolve a relative reference from a base file path (e.g., popup/index.html + app.js -> popup/app.js).
 */
export function resolveRelativePath(baseFile, target) {
  if (!target || typeof target !== 'string') return '';
  if (/^(https?|data|moz-extension|chrome-extension):/i.test(target)) return '';
  if (target.startsWith('/')) return normalizeExtPath(target);
  const idx = baseFile.lastIndexOf('/');
  const dir = idx >= 0 ? baseFile.slice(0, idx + 1) : '';
  return normalizeExtPath(dir + target);
}

/**
 * Extract <script src="..."> targets from HTML source safely without executing or using DOM.
 */
export function extractHtmlScriptSrcs(htmlSource, htmlPath) {
  const scripts = [];
  if (!htmlSource || typeof htmlSource !== 'string') return scripts;

  const scriptTagRegex = /<script\b([^>]*)>/gi;
  const srcAttrRegex = /\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i;

  let match;
  while ((match = scriptTagRegex.exec(htmlSource)) !== null) {
    const attrs = match[1];
    const srcMatch = srcAttrRegex.exec(attrs);
    if (!srcMatch) continue;
    const rawSrc = (srcMatch[1] ?? srcMatch[2] ?? srcMatch[3] ?? '').trim();
    const resolved = resolveRelativePath(htmlPath, rawSrc);
    if (resolved) scripts.push(resolved);
  }
  return scripts;
}

/**
 * Extract static JS script loads (import declarations, dynamic import(), importScripts,
 * new Worker, tabs/scripting.executeScript) from an Acorn AST.
 */
export function extractJsScriptLoads(ast, jsPath) {
  const targets = [];
  if (!ast) return targets;

  function addTarget(raw) {
    if (typeof raw !== 'string') return;
    const resolved = resolveRelativePath(jsPath, raw);
    if (resolved) targets.push(resolved);
  }

  walk.simple(ast, {
    ImportDeclaration(node) {
      if (node.source?.type === 'Literal') addTarget(node.source.value);
    },
    ImportExpression(node) {
      if (node.source?.type === 'Literal') addTarget(node.source.value);
    },
    NewExpression(node) {
      if (node.callee.type === 'Identifier' && node.callee.name === 'Worker' && node.arguments[0]?.type === 'Literal') {
        addTarget(node.arguments[0].value);
      }
    },
    CallExpression(node) {
      const callee = node.callee;
      if (callee.type === 'Identifier' && callee.name === 'importScripts') {
        for (const arg of node.arguments) {
          if (arg.type === 'Literal') addTarget(arg.value);
        }
      }
      if (
        callee.type === 'MemberExpression' &&
        !callee.computed &&
        callee.property.type === 'Identifier' &&
        callee.property.name === 'executeScript' &&
        node.arguments[0]?.type === 'ObjectExpression'
      ) {
        for (const prop of node.arguments[0].properties) {
          if (prop.type !== 'Property' || prop.key.type !== 'Identifier') continue;
          if (prop.key.name === 'file' && prop.value.type === 'Literal') {
            addTarget(prop.value.value);
          }
          if (prop.key.name === 'files' && prop.value.type === 'ArrayExpression') {
            for (const el of prop.value.elements) {
              if (el?.type === 'Literal') addTarget(el.value);
            }
          }
        }
      }
    },
  });

  return targets;
}

/**
 * Discover all manifest entry points and trace reachable JS and HTML files.
 *
 * @param {object} manifest  Parsed manifest.json
 * @param {Map<string, string>} fileContents  Normalized path -> file text
 * @param {function} parseFn  parseSource(source, filename) -> { ast, error }
 */
export function discoverEntrypoints(manifest, fileContents, parseFn) {
  const entryPoints = [];
  const queue = [];
  const seenHtml = new Set();
  const reachableJs = new Set();
  const missingEntryPoints = [];
  const astCache = new Map();

  function enqueueJs(rawPath, sourceLabel) {
    const path = normalizeExtPath(rawPath);
    if (!path) return;
    entryPoints.push({ path, source: sourceLabel });
    if (!fileContents.has(path)) {
      if (!missingEntryPoints.includes(path)) missingEntryPoints.push(path);
      return;
    }
    if (!reachableJs.has(path)) {
      reachableJs.add(path);
      queue.push(path);
    }
  }

  function enqueueHtml(rawPath, sourceLabel) {
    const path = normalizeExtPath(rawPath);
    if (!path || seenHtml.has(path)) return;
    seenHtml.add(path);
    entryPoints.push({ path, source: sourceLabel });
    if (!fileContents.has(path)) {
      if (!missingEntryPoints.includes(path)) missingEntryPoints.push(path);
      return;
    }
    const srcs = extractHtmlScriptSrcs(fileContents.get(path), path);
    for (const s of srcs) {
      enqueueJs(s, `${sourceLabel} (<script>)`);
    }
  }

  // 1. Background scripts / service worker / page
  if (manifest.background) {
    if (Array.isArray(manifest.background.scripts)) {
      for (const s of manifest.background.scripts) enqueueJs(s, 'background.scripts');
    }
    if (typeof manifest.background.service_worker === 'string') {
      enqueueJs(manifest.background.service_worker, 'background.service_worker');
    }
    if (typeof manifest.background.page === 'string') {
      enqueueHtml(manifest.background.page, 'background.page');
    }
  }

  // 2. Content scripts
  if (Array.isArray(manifest.content_scripts)) {
    for (const cs of manifest.content_scripts) {
      if (Array.isArray(cs.js)) {
        for (const s of cs.js) enqueueJs(s, 'content_scripts.js');
      }
    }
  }

  // 3. UI HTML entry points
  const htmlKeys = [
    ['action', 'default_popup'],
    ['browser_action', 'default_popup'],
    ['page_action', 'default_popup'],
    ['sidebar_action', 'default_panel'],
    ['options_ui', 'page'],
  ];
  for (const [parent, child] of htmlKeys) {
    if (manifest[parent] && typeof manifest[parent][child] === 'string') {
      enqueueHtml(manifest[parent][child], `${parent}.${child}`);
    }
  }
  if (typeof manifest.options_page === 'string') enqueueHtml(manifest.options_page, 'options_page');
  if (typeof manifest.devtools_page === 'string') enqueueHtml(manifest.devtools_page, 'devtools_page');
  if (manifest.side_panel && typeof manifest.side_panel.default_path === 'string') {
    enqueueHtml(manifest.side_panel.default_path, 'side_panel.default_path');
  }
  if (manifest.chrome_url_overrides && typeof manifest.chrome_url_overrides === 'object') {
    for (const [k, v] of Object.entries(manifest.chrome_url_overrides)) {
      if (typeof v === 'string') enqueueHtml(v, `chrome_url_overrides.${k}`);
    }
  }

  // 4. BFS walk through static JS imports / executeScript / Worker loads (caching parsed ASTs for Pass 1)
  while (queue.length > 0) {
    const jsPath = queue.shift();
    const content = fileContents.get(jsPath);
    if (!content || !parseFn) continue;
    let parsed = astCache.get(jsPath);
    if (!parsed) {
      parsed = parseFn(content, jsPath);
      astCache.set(jsPath, parsed);
    }
    const { ast } = parsed;
    if (!ast) continue;
    const loads = extractJsScriptLoads(ast, jsPath);
    for (const target of loads) {
      if (fileContents.has(target) && !reachableJs.has(target)) {
        reachableJs.add(target);
        queue.push(target);
      }
    }
  }

  const allJsFiles = Array.from(fileContents.keys())
    .filter(p => /\.(js|mjs)$/i.test(p))
    .sort();
  const unreferencedFiles = allJsFiles.filter(p => !reachableJs.has(p));

  return {
    entryPoints,
    reachableFiles: reachableJs,
    unreferencedFiles,
    missingEntryPoints,
    astCache,
  };
}

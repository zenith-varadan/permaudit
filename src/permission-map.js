/**
 * permission-map.js
 * Loads api-permission-map.json and provides lookup utilities.
 * All mapping rules are explicit; unknown API paths return null with an
 * "unmapped" indicator rather than silently assigning a permission.
 */

import { readFileSync } from 'fs';
import { fileURLToPath } from 'url';
import { join, dirname } from 'path';

const __dirname = dirname(fileURLToPath(import.meta.url));
const MAP_PATH = join(__dirname, '..', 'data', 'api-permission-map.json');

let _mapData = null;

function loadMap() {
  if (!_mapData) {
    const raw = readFileSync(MAP_PATH, 'utf8');
    _mapData = JSON.parse(raw);
  }
  return _mapData;
}

/**
 * Look up the required permission for a detected API path.
 * Matching is prefix-based: the map rule's `pattern` must be a prefix of
 * the detected apiPath (e.g. "browser.history" matches "browser.history.search").
 *
 * @param {string} apiPath  e.g. "browser.history.search"
 * @returns {{
 *   requiredPermission: string|null,  // null means "record usage, no permission assertion"
 *   rule: string,
 *   limitation: string,
 *   mapped: boolean  // true if a rule was found; false if this is an unmapped path
 * }}
 */
export function lookupPermission(apiPath) {
  const map = loadMap();

  for (const entry of map.rules) {
    if (apiPath === entry.pattern || apiPath.startsWith(entry.pattern + '.')) {
      return {
        requiredPermission: entry.requiredPermission,
        rule: entry.rule,
        limitation: entry.limitation,
        mapped: true,
      };
    }
  }

  return {
    requiredPermission: null,
    rule: 'No mapping rule found for this API path.',
    limitation: 'This API path is not covered by the prototype permission map.',
    mapped: false,
  };
}

/**
 * Returns all rules in the map (for documentation/reporting).
 */
export function getAllRules() {
  return loadMap().rules;
}

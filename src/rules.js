export const CATEGORY_WEIGHTS = Object.freeze({ advertising: 3, analytics: 2, social: 1.5, telemetry: 1 });
export const BUILTIN_RULES = Object.freeze([
  { suffix: 'doubleclick.net', category: 'advertising' },
  { suffix: 'googlesyndication.com', category: 'advertising' },
  { suffix: 'googleadservices.com', category: 'advertising' },
  { suffix: 'criteo.com', category: 'advertising' },
  { suffix: 'taboola.com', category: 'advertising' },
  { suffix: 'adnxs.com', category: 'advertising' },
  { suffix: 'google-analytics.com', category: 'analytics' },
  { suffix: 'analytics.google.com', category: 'analytics' },
  { suffix: 'googletagmanager.com', category: 'analytics' },
  { suffix: 'scorecardresearch.com', category: 'analytics' },
  { suffix: 'hotjar.com', category: 'analytics' },
  { suffix: 'mixpanel.com', category: 'analytics' },
  { suffix: 'segment.io', category: 'analytics' },
  { suffix: 'amplitude.com', category: 'analytics' },
  { suffix: 'clarity.ms', category: 'analytics' },
  { suffix: 'facebook.net', category: 'social' },
  { suffix: 'connect.facebook.net', category: 'social' },
  { suffix: 'sentry.io', category: 'telemetry' },
  { suffix: 'bugsnag.com', category: 'telemetry' }
]);
const DOMAIN_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export function normalizeDomain(raw) {
  if (typeof raw !== 'string') return null;
  let value = raw.trim().toLowerCase();
  if (value.endsWith('.')) value = value.slice(0, -1);
  if (!value || value.length > 253) return null;
  const labels = value.split('.');
  if (labels.some((label) => !DOMAIN_LABEL.test(label))) return null;
  return value;
}

export function normalizeSuffix(raw) {
  if (typeof raw !== 'string') return null;
  let value = raw.trim().toLowerCase();
  while (value.startsWith('.')) value = value.slice(1);
  while (value.endsWith('.')) value = value.slice(0, -1);
  if (!value.includes('.')) return null;
  return normalizeDomain(value);
}

export function compileRules(customRules = []) {
  if (!Array.isArray(customRules)) throw new TypeError('custom rules must be an array');
  const merged = new Map();
  for (const rule of BUILTIN_RULES) merged.set(rule.suffix, { suffix: rule.suffix, category: rule.category });
  for (const raw of customRules) {
    if (!raw || typeof raw !== 'object') throw new RangeError('custom rule must be an object');
    const suffix = normalizeSuffix(raw.suffix);
    if (!suffix) throw new RangeError('custom rule has an invalid suffix');
    if (typeof raw.category !== 'string' || !Object.prototype.hasOwnProperty.call(CATEGORY_WEIGHTS, raw.category)) {
      throw new RangeError('custom rule has an unknown category: ' + String(raw.category));
    }
    merged.set(suffix, { suffix, category: raw.category });
  }
  return [...merged.values()].sort((a, b) => b.suffix.length - a.suffix.length || a.suffix.localeCompare(b.suffix));
}

export function classify(domain, rules) {
  const value = normalizeDomain(domain);
  if (!value) return null;
  for (const rule of rules) {
    if (value === rule.suffix || value.endsWith('.' + rule.suffix)) return rule;
  }
  return null;
}
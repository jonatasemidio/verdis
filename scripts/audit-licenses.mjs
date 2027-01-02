#!/usr/bin/env node
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';

const ALLOWED_TOKENS = new Set([
  'MIT',
  'Apache-2.0',
  'BSD-2-Clause',
  'BSD-3-Clause',
  'ISC',
  '0BSD',
  'Zlib',
  'CC0-1.0',
  'Unlicense',
  'BlueOak-1.0.0',
  'Python-2.0',
  'CC-BY-4.0',
  'MIT-0',
]);

const BANNED_PATTERNS = [/\bGPL\b/i, /\bAGPL\b/i, /\bLGPL\b/i, /\bSSPL\b/i, /\bBSL\b/i, /\bRSAL\b/i, /\bMPL\b/i, /\bEPL\b/i];

function parseLicenseExpression(raw) {
  if (!raw) return null;
  if (typeof raw === 'string') return raw.trim();
  if (typeof raw === 'object' && typeof raw.type === 'string') return raw.type.trim();
  return null;
}

function isAllowed(expr) {
  if (!expr) return false;
  // Support OR expressions where at least one branch is allowed
  const orBranches = expr.replace(/[()]/g, '').split(/\s+OR\s+/i);
  for (const branch of orBranches) {
    const andTokens = branch.split(/\s+AND\s+/i).map((s) => s.trim()).filter(Boolean);
    if (andTokens.length > 0 && andTokens.every((t) => ALLOWED_TOKENS.has(t))) {
      return true;
    }
  }
  return false;
}

const root = join(process.cwd(), 'node_modules');
const violations = [];
let scanned = 0;

function walkPackages(dir) {
  let entries;
  try {
    entries = readdirSync(dir);
  } catch {
    return;
  }
  for (const entry of entries) {
    if (entry.startsWith('.')) continue;
    const full = join(dir, entry);
    let st;
    try {
      st = statSync(full);
    } catch {
      continue;
    }
    if (!st.isDirectory()) continue;
    if (entry.startsWith('@')) {
      walkPackages(full);
      continue;
    }
    const pkgPath = join(full, 'package.json');
    try {
      const pkg = JSON.parse(readFileSync(pkgPath, 'utf8'));
      scanned += 1;
      const expr = parseLicenseExpression(pkg.license) || (Array.isArray(pkg.licenses) ? pkg.licenses.map((l) => l.type).join(' OR ') : null);
      if (!isAllowed(expr)) {
        const isBanned = expr && BANNED_PATTERNS.some((p) => p.test(expr));
        violations.push({
          name: `${pkg.name}@${pkg.version}`,
          license: expr ?? 'UNKNOWN',
          severity: isBanned ? 'BANNED' : 'UNAPPROVED',
        });
      }
    } catch {
      // ignore non-package folders
    }
    const nested = join(full, 'node_modules');
    try {
      if (statSync(nested).isDirectory()) walkPackages(nested);
    } catch {
      // no nested node_modules
    }
  }
}

walkPackages(root);

if (violations.length > 0) {
  console.error(`License audit FAILED: ${violations.length} violation(s) across ${scanned} packages:`);
  for (const v of violations) {
    console.error(`  - [${v.severity}] ${v.name}: ${v.license}`);
  }
  process.exit(1);
}

console.log(`License audit PASSED: 0 violations across ${scanned} installed packages (strictly permissive).`);

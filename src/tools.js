'use strict';
// Pro tools for Log4j2 & Logback Auditor.
const vscode = require('vscode');
const fs = require('fs');
const path = require('path');
const {
  parseLog4jLogbackConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
} = require('./log4jlogback');

const MATCH_RE = /^(log4j2(-spring)?\.(xml|ya?ml|properties)|logback(-spring|-test)?\.xml)$/i;

function uniquePath(targetPath) {
  if (!fs.existsSync(targetPath)) return targetPath;
  const dir = path.dirname(targetPath);
  const ext = path.extname(targetPath);
  const base = path.basename(targetPath, ext);
  for (let i = 1; i < 10000; i += 1) {
    const cand = path.join(dir, `${base}-${i}${ext}`);
    if (!fs.existsSync(cand)) return cand;
  }
  return path.join(dir, `${base}-${Date.now()}${ext}`);
}

async function resolveTargetUri(uri, provider, openLabel = 'Select Log4j2 or Logback config file') {
  if (uri && uri.scheme) return uri;
  if (provider && provider.active && provider.active.uri) return provider.active.uri;
  const ed = vscode.window.activeTextEditor;
  if (ed && ed.document && MATCH_RE.test(path.basename(ed.document.uri.fsPath || ed.document.uri.path))) {
    return ed.document.uri;
  }
  const picked = await vscode.window.showOpenDialog({
    canSelectMany: false,
    filters: { 'Java Logging Configs': ['xml', 'yaml', 'yml', 'properties'] },
    openLabel,
  });
  return picked && picked[0] ? picked[0] : null;
}

function listConfigFilesInDir(dirPath, maxDepth = 4) {
  const out = [];
  function walk(dir, depth) {
    if (depth > maxDepth) return;
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return; }
    for (const e of entries) {
      if (e.name === 'node_modules' || e.name === '.git' || e.name === 'target' || e.name === 'build') continue;
      const full = path.join(dir, e.name);
      if (e.isFile() && MATCH_RE.test(e.name)) out.push(full);
      else if (e.isDirectory() && depth < maxDepth) walk(full, depth + 1);
    }
  }
  walk(dirPath, 0);
  return out.sort();
}

function createTools({ provider, pro, reach }) {
  async function auditLog4jLogbackConfig(uri, opts = {}) {
    if (!(await pro.allowed('auditLog4jLogbackConfig', opts))) return undefined;
    const target = await resolveTargetUri(uri, provider);
    if (!target) return undefined;

    const targetPath = target.fsPath;
    const isDir = target.scheme === 'file' && fs.existsSync(targetPath) && fs.statSync(targetPath).isDirectory();
    const files = isDir ? listConfigFilesInDir(targetPath) : [targetPath];
    if (!files.length) {
      vscode.window.showInformationMessage('No Log4j2 or Logback config files were found in this folder.');
      return undefined;
    }

    const entries = [];
    for (const f of files) {
      const buf = f === targetPath && target.scheme !== 'file'
        ? Buffer.from(await vscode.workspace.fs.readFile(target))
        : fs.readFileSync(f);
      const label = isDir ? path.relative(targetPath, f) : path.basename(f);
      entries.push({ fileName: label, parsed: parseLog4jLogbackConfig(buf, path.basename(f)) });
    }
    const md = buildAuditMarkdown(entries);
    const doc = await vscode.workspace.openTextDocument({ content: md, language: 'markdown' });
    await vscode.window.showTextDocument(doc, { preview: false });
    await pro.produced('auditLog4jLogbackConfig');
    if (reach) reach.refresh();
    return { files: files.length, markdown: md };
  }

  async function diffLog4jLogbackConfig(uri, opts = {}) {
    if (!(await pro.allowed('diffLog4jLogbackConfig', opts))) return undefined;
    const left = await resolveTargetUri(uri, provider, 'Select baseline Java logging config');
    if (!left) return undefined;

    let right = opts.compareUri || null;
    if (!right) {
      const picked = await vscode.window.showOpenDialog({
        canSelectMany: false,
        filters: { 'Java Logging Configs': ['xml', 'yaml', 'yml', 'properties'] },
        openLabel: 'Select second Java logging config to compare',
      });
      right = picked && picked[0] ? picked[0] : null;
    }
    if (!right) return undefined;

    const leftBuf = Buffer.from(await vscode.workspace.fs.readFile(left));
    const rightBuf = Buffer.from(await vscode.workspace.fs.readFile(right));
    const leftName = path.basename(left.fsPath || left.path);
    const rightName = path.basename(right.fsPath || right.path);
    const md = buildDiffMarkdown(
      leftName,
      parseLog4jLogbackConfig(leftBuf, leftName),
      rightName,
      parseLog4jLogbackConfig(rightBuf, rightName),
    );
    const doc = await vscode.workspace.openTextDocument({ content: md, language: 'markdown' });
    await vscode.window.showTextDocument(doc, { preview: false });
    await pro.produced('diffLog4jLogbackConfig');
    if (reach) reach.refresh();
    return { markdown: md };
  }

  async function exportLog4jLogbackInventory(uri, opts = {}) {
    if (!(await pro.allowed('exportLog4jLogbackInventory', opts))) return undefined;
    const target = await resolveTargetUri(uri, provider);
    if (!target) return undefined;

    const buf = Buffer.from(await vscode.workspace.fs.readFile(target));
    const name = path.basename(target.fsPath || target.path);
    const parsed = parseLog4jLogbackConfig(buf, name);
    const baseDir = opts.outDir || path.dirname(target.fsPath || process.cwd());
    const stem = name.replace(/^\./, '').replace(/[^a-zA-Z0-9_-]+/g, '-');
    const mdPath = uniquePath(path.join(baseDir, `${stem}-logging-inventory.md`));
    const csvPath = uniquePath(path.join(baseDir, `${stem}-logging-inventory.csv`));
    fs.writeFileSync(mdPath, buildInventoryMarkdown(parsed, name), 'utf8');
    fs.writeFileSync(csvPath, buildInventoryCsv(parsed), 'utf8');
    const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(mdPath));
    await vscode.window.showTextDocument(doc, { preview: false });
    await pro.produced('exportLog4jLogbackInventory');
    if (reach) reach.refresh();
    return { mdPath, csvPath };
  }

  return { auditLog4jLogbackConfig, diffLog4jLogbackConfig, exportLog4jLogbackInventory };
}

module.exports = { createTools, uniquePath, listConfigFilesInDir };

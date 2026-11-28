'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseLog4jLogbackConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
} = require('../src/log4jlogback');
const { Log4jLogbackViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

const sampleLog4j = fs.readFileSync(path.join(__dirname, '..', 'samples', 'log4j2.xml'), 'utf8');
const sampleLogback = fs.readFileSync(path.join(__dirname, '..', 'samples', 'logback-spring.xml'), 'utf8');

describe('Log4j2 & Logback Auditor parser and security checks', () => {
  it('parses sample log4j2.xml with appenders, loggers, properties and findings', () => {
    const parsed = parseLog4jLogbackConfig(sampleLog4j, 'log4j2.xml');
    assert.equal(parsed.meta.format, 'Log4j2 XML');
    assert.equal(parsed.meta.rootLevel, 'DEBUG');
    assert.equal(parsed.stats.appenderCount, 3);
    assert.equal(parsed.stats.loggerCount, 2);
    assert.equal(parsed.stats.propertyCount, 2);
    assert.ok(parsed.stats.findingErrors >= 3);
    assert.ok(parsed.stats.findingWarnings >= 4);
  });

  it('flags JNDI lookup, cleartext network appender, hardcoded secret, PII pattern, debug root and missing retention', () => {
    const parsed = parseLog4jLogbackConfig(sampleLog4j, 'log4j2.xml');
    const rules = new Set(parsed.findings.map((f) => f.rule));
    assert.ok(rules.has('log-jndi-lookup'));
    assert.ok(rules.has('log-insecure-network-appender'));
    assert.ok(rules.has('log-hardcoded-secret'));
    assert.ok(rules.has('log-pii-pattern'));
    assert.ok(rules.has('log-debug-root'));
    assert.ok(rules.has('log-missing-retention'));
    assert.ok(rules.has('log-hardcoded-abs-path'));
    assert.ok(rules.has('log-status-trace'));
  });

  it('parses sample logback-spring.xml and flags debug=true and unrotated FileAppender', () => {
    const parsed = parseLog4jLogbackConfig(sampleLogback, 'logback-spring.xml');
    assert.equal(parsed.meta.format, 'Logback XML');
    assert.equal(parsed.meta.rootLevel, 'INFO');
    const rules = new Set(parsed.findings.map((f) => f.rule));
    assert.ok(rules.has('log-status-trace'));
    assert.ok(rules.has('log-unbounded-file'));
  });

  it('parses log4j2.properties and flags verbose root and cleartext socket', () => {
    const props = [
      'status = warn',
      'property.apiKey = raw-secret-123',
      'appender.sock.type = Socket',
      'appender.sock.name = Siem',
      'appender.sock.host = 10.0.0.5',
      'rootLogger.level = TRACE',
    ].join('\n');
    const parsed = parseLog4jLogbackConfig(props, 'log4j2.properties');
    assert.equal(parsed.meta.format, 'Log4j2 Properties');
    const rules = new Set(parsed.findings.map((f) => f.rule));
    assert.ok(rules.has('log-hardcoded-secret'));
    assert.ok(rules.has('log-insecure-network-appender'));
    assert.ok(rules.has('log-debug-root'));
  });

  it('reports zero findings on strict log4j2.xml', () => {
    const clean = [
      '<Configuration status="WARN">',
      '  <Appenders>',
      '    <RollingFile name="App" fileName="/var/log/app/service.log" filePattern="/var/log/app/service-%i.log.gz">',
      '      <PatternLayout pattern="%d{ISO8601} %-5p %c{1} - %m%n" />',
      '      <DefaultRolloverStrategy max="14" />',
      '    </RollingFile>',
      '  </Appenders>',
      '  <Loggers><Root level="INFO"><AppenderRef ref="App" /></Root></Loggers>',
      '</Configuration>',
    ].join('\n');
    const parsed = parseLog4jLogbackConfig(clean, 'log4j2.xml');
    assert.equal(parsed.stats.findingErrors, 0);
    assert.equal(parsed.stats.findingWarnings, 0);
  });

  it('supports view model filtering, pagination and detail lookup', () => {
    const parsed = parseLog4jLogbackConfig(sampleLog4j, 'log4j2.xml');
    const vm = new Log4jLogbackViewModel(parsed, 'log4j2.xml', sampleLog4j.length);
    assert.equal(vm.totalCount(), parsed.rows.length);
    const fCount = vm.setFilter({ kind: 'findings' });
    assert.ok(fCount > 0 && fCount <= vm.totalCount());
    const tCount = vm.setFilter({ text: 'SiemSocket' });
    assert.equal(tCount, 1);
    const page = vm.rows(0, 5);
    assert.ok(page.length >= 1);
    const detail = vm.detail(page[0].index);
    assert.ok(detail && detail.name);
  });

  it('builds Markdown audit, diff, inventory and CSV reports', () => {
    const p1 = parseLog4jLogbackConfig(sampleLog4j, 'log4j2.xml');
    const p2 = parseLog4jLogbackConfig(sampleLogback, 'logback-spring.xml');
    const audit = buildAuditMarkdown([{ fileName: 'log4j2.xml', parsed: p1 }]);
    assert.ok(audit.includes('Java Logging Security & Hygiene Audit'));
    const diff = buildDiffMarkdown('log4j2.xml', p1, 'logback-spring.xml', p2);
    assert.ok(diff.includes('Java Logging Config Diff'));
    const invMd = buildInventoryMarkdown(p1, 'log4j2.xml');
    assert.ok(invMd.includes('Java Logging Inventory'));
    const invCsv = buildInventoryCsv(p1);
    assert.ok(invCsv.startsWith('name,scope,kind,value,security,risk,line\n'));
  });

  it('produces strict CSP in editorHtml', () => {
    const html = editorHtml({ cspSource: 'vscode-webview://x', script: 'v.js', styleUri: 'v.css', title: 'log4j2.xml', nonce: 'abc123' });
    assert.ok(html.includes("default-src 'none'"));
    assert.ok(csp('vscode-webview://x', 'abc123').includes("script-src 'nonce-abc123'"));
  });
});

'use strict';
// Offline static parser and security auditor for Log4j2 (XML/YAML/Properties) and Logback (XML).
// Zero subprocesses, zero network calls.

const NETWORK_APPENDERS = new Set([
  'socket', 'socketappender', 'syslog', 'syslogappender', 'jms', 'jmsappender',
  'smtp', 'smtpappender', 'http', 'httpappender', 'kafka', 'kafkaappender',
]);
const VERBOSE_LEVELS = new Set(['ALL', 'TRACE', 'DEBUG']);
const PII_RE = /(password|passwd|secret|token|apikey|api_key|ssn|creditcard|authorization|cookie|bearer)/i;
const SECRET_KEY_RE = /(password|passwd|secret|token|apikey|api_key|smtpPassword|jdbc\.password)/i;
const ABS_USER_PATH_RE = /(\/Users\/[^/\s"'<>]+|\/home\/[^/\s"'<>]+|[A-Za-z]:\\Users\\[^\\\s"'<>]+)/;
const JNDI_RE = /(\$\{\s*jndi\s*:|JndiLookup|JndiManager|JMSAppender|java:comp\/env)/i;
const DTD_RE = /<!(?:DOCTYPE|ENTITY)\b/i;

function detectFormat(fileName, text) {
  const lower = String(fileName || '').toLowerCase();
  if (lower.endsWith('.properties')) return 'Log4j2 Properties';
  if (lower.endsWith('.yaml') || lower.endsWith('.yml')) return 'Log4j2 YAML';
  if (lower.includes('logback') || /<configuration\b/i.test(text) && /<appender\b/i.test(text)) return 'Logback XML';
  return 'Log4j2 XML';
}

function parseXmlAttrs(attrStr) {
  const attrs = {};
  const re = /([A-Za-z0-9_.:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
  let m;
  while ((m = re.exec(attrStr || '')) !== null) {
    attrs[m[1]] = m[2] !== undefined ? m[2] : m[3];
  }
  return attrs;
}

function lineNumberAt(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function parseLog4jLogbackConfig(input, fileName = 'log4j2.xml') {
  const rawText = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const lines = rawText.split(/\r?\n/);
  const format = detectFormat(fileName, rawText);

  const meta = {
    format,
    rootLevel: 'unknown',
    statusMode: 'default',
    monitorInterval: 'none',
    jndiRisk: 'none',
  };

  const appenders = [];
  const loggers = [];
  const properties = [];
  const settings = [];
  const findings = [];
  const hygieneItems = [];

  function addFinding(severity, category, rule, target, message, line = 1) {
    findings.push({ severity, category, rule, target, message, line });
    hygieneItems.push({ target, check: rule, status: severity, detail: message, line });
  }

  // Global raw text security checks
  if (DTD_RE.test(rawText)) {
    const idx = rawText.search(DTD_RE);
    addFinding('error', 'Security', 'log-xxe-dtd', fileName, 'XML DOCTYPE/ENTITY declaration found; disable external DTDs to prevent XXE.', lineNumberAt(rawText, idx));
  }
  if (JNDI_RE.test(rawText)) {
    const idx = rawText.search(JNDI_RE);
    meta.jndiRisk = 'detected';
    addFinding('error', 'Security', 'log-jndi-lookup', fileName, 'JNDI lookup or JMSAppender pattern detected (Log4Shell / JNDI injection risk).', lineNumberAt(rawText, idx));
  }

  if (format === 'Log4j2 XML' || format === 'Logback XML') {
    // Root <Configuration ...> or <configuration ...>
    const cfgMatch = /<configuration\b([^>]*)>/i.exec(rawText);
    if (cfgMatch) {
      const a = parseXmlAttrs(cfgMatch[1]);
      const ln = lineNumberAt(rawText, cfgMatch.index);
      if (a.status) {
        meta.statusMode = a.status;
        settings.push({ name: 'status', scope: 'Configuration', value: a.status, line: ln, raw: cfgMatch[0] });
        if (VERBOSE_LEVELS.has(a.status.toUpperCase())) {
          addFinding('warning', 'Hygiene', 'log-status-trace', 'Configuration', `Internal status logging is set to ${a.status}; set WARN or ERROR in production.`, ln);
        }
      }
      if (a.debug && a.debug.toLowerCase() === 'true') {
        meta.statusMode = 'debug=true';
        settings.push({ name: 'debug', scope: 'configuration', value: 'true', line: ln, raw: cfgMatch[0] });
        addFinding('warning', 'Hygiene', 'log-status-trace', 'configuration', 'Logback debug="true" emits internal startup diagnostics in production.', ln);
      }
      if (a.monitorInterval) {
        meta.monitorInterval = `${a.monitorInterval}s`;
        settings.push({ name: 'monitorInterval', scope: 'Configuration', value: a.monitorInterval, line: ln, raw: cfgMatch[0] });
      }
    }

    // Properties: <Property name="k">v</Property> or <property name="k" value="v"/>
    const propRe = /<property\b([^>]*?)(?:\/>|>([\s\S]*?)<\/property>)/gi;
    let pm;
    while ((pm = propRe.exec(rawText)) !== null) {
      const a = parseXmlAttrs(pm[1]);
      const ln = lineNumberAt(rawText, pm.index);
      const name = a.name || 'unnamed';
      const val = a.value !== undefined ? a.value : (pm[2] || '').trim();
      properties.push({ name, value: val, scope: 'Properties', line: ln, raw: pm[0].trim() });
      if (SECRET_KEY_RE.test(name) && val && !val.startsWith('${')) {
        addFinding('error', 'Security', 'log-hardcoded-secret', name, `Property "${name}" contains a hardcoded secret instead of an environment variable.`, ln);
      }
      if (ABS_USER_PATH_RE.test(val)) {
        addFinding('warning', 'Hygiene', 'log-hardcoded-abs-path', name, `Property "${name}" references a local user path (${val}).`, ln);
      }
    }

    // Logback <appender name="..." class="...">...</appender>
    if (format === 'Logback XML') {
      const appRe = /<appender\b([^>]*)>([\s\S]*?)<\/appender>/gi;
      let am;
      while ((am = appRe.exec(rawText)) !== null) {
        const a = parseXmlAttrs(am[1]);
        const body = am[2];
        const ln = lineNumberAt(rawText, am.index);
        const cls = a.class || 'Appender';
        const shortType = cls.split('.').pop();
        const fileMatch = /<file>([^<]+)<\/file>/i.exec(body);
        const target = fileMatch ? fileMatch[1].trim() : (/<host>([^<]+)<\/host>/i.exec(body) ? /<host>([^<]+)<\/host>/i.exec(body)[1].trim() : 'stdout');
        const patMatch = /<pattern>([\s\S]*?)<\/pattern>/i.exec(body);
        const pattern = patMatch ? patMatch[1].trim() : '';
        const hasRetention = /<(?:maxHistory|totalSizeCap|maxFileSize)\b/i.test(body);
        const hasTls = /<ssl\b|SSLSocketAppender|https:\/\//i.test(body) || /SSL/i.test(shortType);
        appenders.push({ name: a.name || shortType, type: shortType, target, pattern, hasRetention, hasTls, line: ln, raw: am[0].slice(0, 400) });
      }
    } else {
      // Log4j2 XML appenders inside <Appenders>...</Appenders>
      const appBlock = /<Appenders\b[^>]*>([\s\S]*?)<\/Appenders>/i.exec(rawText);
      if (appBlock) {
        const baseIdx = appBlock.index + appBlock[0].indexOf(appBlock[1]);
        const tagRe = /<(Console|File|RollingFile|RollingRandomAccessFile|Socket|Syslog|JMS|SMTP|Async|Http|Kafka)\b([^>]*?)(?:\/>|>([\s\S]*?)<\/\1>)/gi;
        let tm;
        while ((tm = tagRe.exec(appBlock[1])) !== null) {
          const type = tm[1];
          const a = parseXmlAttrs(tm[2]);
          const body = tm[3] || '';
          const ln = lineNumberAt(rawText, baseIdx + tm.index);
          const target = a.fileName || a.host || a.url || a.target || 'stdout';
          const patMatch = /pattern\s*=\s*"([^"]+)"/i.exec(body);
          const pattern = patMatch ? patMatch[1] : (a.pattern || '');
          const hasRetention = /DefaultRolloverStrategy|max\s*=|Delete\b|IfAccumulatedFileCount|IfAccumulatedFileSize/i.test(body);
          const hasTls = /<Ssl\b|protocol\s*=\s*"SSL"|https:\/\//i.test(body + ' ' + tm[2]);
          appenders.push({ name: a.name || type, type, target, pattern, hasRetention, hasTls, line: ln, raw: tm[0].slice(0, 400) });
        }
      }
    }

    // Loggers: <Root level="..."> and <Logger name="..." level="...">
    const rootRe = /<root\b([^>]*?)(?:\/>|>([\s\S]*?)<\/root>)/gi;
    let rm;
    while ((rm = rootRe.exec(rawText)) !== null) {
      const a = parseXmlAttrs(rm[1]);
      const ln = lineNumberAt(rawText, rm.index);
      const level = (a.level || 'INFO').toUpperCase();
      meta.rootLevel = level;
      loggers.push({ name: 'ROOT', level, additivity: 'n/a', line: ln, raw: rm[0].slice(0, 260) });
      if (VERBOSE_LEVELS.has(level)) {
        addFinding('warning', 'Hygiene', 'log-debug-root', 'ROOT', `Root logger level is ${level}; use INFO or WARN in production to avoid PII and disk bloat.`, ln);
      }
    }
    const loggerRe = /<logger\b([^>]*?)(?:\/>|>([\s\S]*?)<\/logger>)/gi;
    let lm;
    while ((lm = loggerRe.exec(rawText)) !== null) {
      const a = parseXmlAttrs(lm[1]);
      const ln = lineNumberAt(rawText, lm.index);
      const name = a.name || 'unnamed';
      const level = (a.level || 'INHERITED').toUpperCase();
      const additivity = a.additivity !== undefined ? a.additivity : 'true';
      loggers.push({ name, level, additivity, line: ln, raw: lm[0].slice(0, 260) });
    }
  } else if (format === 'Log4j2 Properties') {
    const appMap = new Map();
    const logMap = new Map();
    for (let i = 0; i < lines.length; i += 1) {
      const raw = lines[i].trim();
      if (!raw || raw.startsWith('#') || raw.startsWith('!')) continue;
      const eq = raw.indexOf('=');
      if (eq < 0) continue;
      const k = raw.slice(0, eq).trim();
      const v = raw.slice(eq + 1).trim();
      const ln = i + 1;
      if (k === 'status') {
        meta.statusMode = v;
        settings.push({ name: k, scope: 'Configuration', value: v, line: ln, raw });
        if (VERBOSE_LEVELS.has(v.toUpperCase())) {
          addFinding('warning', 'Hygiene', 'log-status-trace', k, `Internal status logging is set to ${v}.`, ln);
        }
      } else if (k.startsWith('property.')) {
        const pn = k.slice('property.'.length);
        properties.push({ name: pn, value: v, scope: 'Properties', line: ln, raw });
        if (SECRET_KEY_RE.test(pn) && v && !v.startsWith('${')) {
          addFinding('error', 'Security', 'log-hardcoded-secret', pn, `Property "${pn}" contains a hardcoded secret.`, ln);
        }
        if (ABS_USER_PATH_RE.test(v)) {
          addFinding('warning', 'Hygiene', 'log-hardcoded-abs-path', pn, `Property "${pn}" references a local user path.`, ln);
        }
      } else if (k.startsWith('appender.')) {
        const parts = k.split('.');
        const id = parts[1] || 'default';
        const sub = parts.slice(2).join('.');
        if (!appMap.has(id)) appMap.set(id, { name: id, type: 'Appender', target: 'stdout', pattern: '', hasRetention: false, hasTls: false, line: ln, raw });
        const entry = appMap.get(id);
        if (sub === 'type') entry.type = v;
        else if (sub === 'name') entry.name = v;
        else if (sub === 'fileName' || sub === 'host' || sub === 'target') entry.target = v;
        else if (sub.endsWith('pattern')) entry.pattern = v;
        else if (sub.includes('strategy.max') || sub.includes('Delete')) entry.hasRetention = true;
        else if (sub.includes('ssl') || /SSL|TLS/i.test(v)) entry.hasTls = true;
      } else if (k === 'rootLogger.level') {
        meta.rootLevel = v.toUpperCase();
        loggers.push({ name: 'ROOT', level: meta.rootLevel, additivity: 'n/a', line: ln, raw });
        if (VERBOSE_LEVELS.has(meta.rootLevel)) {
          addFinding('warning', 'Hygiene', 'log-debug-root', 'ROOT', `Root logger level is ${meta.rootLevel}.`, ln);
        }
      } else if (k.startsWith('logger.')) {
        const parts = k.split('.');
        const id = parts[1] || 'default';
        const sub = parts.slice(2).join('.');
        if (!logMap.has(id)) logMap.set(id, { name: id, level: 'INFO', additivity: 'true', line: ln, raw });
        const entry = logMap.get(id);
        if (sub === 'name') entry.name = v;
        else if (sub === 'level') entry.level = v.toUpperCase();
        else if (sub === 'additivity') entry.additivity = v;
      } else {
        settings.push({ name: k, scope: 'Properties', value: v, line: ln, raw });
      }
    }
    for (const a of appMap.values()) appenders.push(a);
    for (const l of logMap.values()) loggers.push(l);
  } else {
    // Log4j2 YAML (lightweight line parser)
    let section = '';
    let curApp = null;
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const ln = i + 1;
      const kv = /^([A-Za-z0-9_.-]+)\s*:\s*(.*)$/.exec(trimmed.replace(/^-\s+/, ''));
      if (!kv) continue;
      const k = kv[1];
      const v = kv[2].replace(/^["']|["']$/g, '').trim();
      if (k === 'status' && v) {
        meta.statusMode = v;
        settings.push({ name: 'status', scope: 'Configuration', value: v, line: ln, raw: trimmed });
        if (VERBOSE_LEVELS.has(v.toUpperCase())) {
          addFinding('warning', 'Hygiene', 'log-status-trace', 'status', `Internal status logging is set to ${v}.`, ln);
        }
      } else if (k === 'Appenders' || k === 'Loggers' || k === 'Properties') {
        section = k;
        curApp = null;
      } else if (section === 'Appenders' && /^(Console|File|RollingFile|Socket|Syslog|JMS|SMTP|Async)$/i.test(k)) {
        curApp = { name: k, type: k, target: 'stdout', pattern: '', hasRetention: false, hasTls: false, line: ln, raw: trimmed };
        appenders.push(curApp);
      } else if (section === 'Appenders' && curApp) {
        if (k === 'name' && v) curApp.name = v;
        else if ((k === 'fileName' || k === 'host' || k === 'target') && v) curApp.target = v;
        else if (k === 'pattern' && v) curApp.pattern = v;
        else if (k === 'max' || k === 'DefaultRolloverStrategy') curApp.hasRetention = true;
        else if (k === 'Ssl' || /SSL|TLS/i.test(v)) curApp.hasTls = true;
      } else if (section === 'Loggers' && k === 'level' && v) {
        const up = v.toUpperCase();
        if (meta.rootLevel === 'unknown') {
          meta.rootLevel = up;
          loggers.push({ name: 'ROOT', level: up, additivity: 'n/a', line: ln, raw: trimmed });
          if (VERBOSE_LEVELS.has(up)) {
            addFinding('warning', 'Hygiene', 'log-debug-root', 'ROOT', `Root logger level is ${up}.`, ln);
          }
        } else {
          loggers.push({ name: `logger@${ln}`, level: up, additivity: 'true', line: ln, raw: trimmed });
        }
      } else if (section === 'Properties' && v) {
        properties.push({ name: k, value: v, scope: 'Properties', line: ln, raw: trimmed });
        if (SECRET_KEY_RE.test(k) && !v.startsWith('${')) {
          addFinding('error', 'Security', 'log-hardcoded-secret', k, `Property "${k}" contains a hardcoded secret.`, ln);
        }
      }
    }
  }

  // Evaluate appender security & hygiene rules
  for (const app of appenders) {
    const lowType = app.type.toLowerCase();
    if (NETWORK_APPENDERS.has(lowType) && !app.hasTls) {
      addFinding('error', 'Security', 'log-insecure-network-appender', app.name, `${app.type} "${app.name}" sends logs over the network without explicit TLS/SSL.`, app.line);
    }
    if (lowType === 'file' || lowType === 'fileappender') {
      addFinding('warning', 'Hygiene', 'log-unbounded-file', app.name, `${app.type} "${app.name}" writes to "${app.target}" without log rotation; use RollingFileAppender.`, app.line);
    }
    if ((lowType.includes('rolling') || lowType === 'rollingfile') && !app.hasRetention) {
      addFinding('warning', 'Hygiene', 'log-missing-retention', app.name, `Rolling appender "${app.name}" has no MaxHistory, TotalSizeCap or rollover max limit.`, app.line);
    }
    if (app.pattern && PII_RE.test(app.pattern)) {
      addFinding('warning', 'Security', 'log-pii-pattern', app.name, `Layout pattern on "${app.name}" references sensitive/PII fields (${app.pattern.slice(0, 80)}).`, app.line);
    }
    if (ABS_USER_PATH_RE.test(app.target)) {
      addFinding('warning', 'Hygiene', 'log-hardcoded-abs-path', app.name, `Appender "${app.name}" writes to a hardcoded user path (${app.target}).`, app.line);
    }
    if (SECRET_KEY_RE.test(app.raw) && !/\$\{/.test(app.raw) && /password\s*=\s*["'][^"']+["']|<password>[^<$]+<\/password>/i.test(app.raw)) {
      addFinding('error', 'Security', 'log-hardcoded-secret', app.name, `Appender "${app.name}" embeds a hardcoded password.`, app.line);
    }
    if (lowType.includes('async') && /discardingThreshold\s*>\s*0|neverBlock\s*=\s*"false"/i.test(app.raw)) {
      addFinding('warning', 'Hygiene', 'log-async-discard', app.name, `Async appender "${app.name}" may block or discard events under load.`, app.line);
    }
  }

  // Build unified table rows
  const rows = [];
  let idx = 0;

  function findingsFor(name) {
    return findings.filter((f) => f.target === name);
  }

  for (const a of appenders) {
    const f = findingsFor(a.name);
    const err = f.filter((x) => x.severity === 'error').length;
    const warn = f.filter((x) => x.severity === 'warning').length;
    rows.push({
      index: idx++,
      line: a.line,
      name: a.name,
      scope: a.type,
      kind: 'appender',
      value: a.target,
      security: a.hasTls ? 'tls' : (NETWORK_APPENDERS.has(a.type.toLowerCase()) ? 'cleartext' : 'local'),
      badge: a.hasRetention ? 'rotated' : (a.type.toLowerCase().includes('file') ? 'no-cap' : ''),
      risk: err ? `${err} error` : (warn ? `${warn} warning` : 'ok'),
      errorCount: err,
      warningCount: warn,
      raw: a.raw,
      findings: f,
      attrs: [
        { key: 'Type', value: a.type },
        { key: 'Target', value: a.target },
        { key: 'Pattern', value: a.pattern || 'default' },
        { key: 'Retention Cap', value: a.hasRetention ? 'configured' : 'none' },
        { key: 'Line', value: String(a.line) },
      ],
    });
  }

  for (const l of loggers) {
    const f = findingsFor(l.name);
    const err = f.filter((x) => x.severity === 'error').length;
    const warn = f.filter((x) => x.severity === 'warning').length;
    rows.push({
      index: idx++,
      line: l.line,
      name: l.name,
      scope: 'Logger',
      kind: 'logger',
      value: l.level,
      security: VERBOSE_LEVELS.has(l.level) ? 'verbose' : 'standard',
      badge: l.additivity === 'false' ? 'no-add' : '',
      risk: err ? `${err} error` : (warn ? `${warn} warning` : 'ok'),
      errorCount: err,
      warningCount: warn,
      raw: l.raw,
      findings: f,
      attrs: [
        { key: 'Logger', value: l.name },
        { key: 'Level', value: l.level },
        { key: 'Additivity', value: l.additivity },
        { key: 'Line', value: String(l.line) },
      ],
    });
  }

  for (const p of properties) {
    const f = findingsFor(p.name);
    const err = f.filter((x) => x.severity === 'error').length;
    const warn = f.filter((x) => x.severity === 'warning').length;
    rows.push({
      index: idx++,
      line: p.line,
      name: p.name,
      scope: p.scope,
      kind: 'property',
      value: SECRET_KEY_RE.test(p.name) ? '[REDACTED]' : p.value,
      security: err ? 'secret' : 'config',
      badge: '',
      risk: err ? `${err} error` : (warn ? `${warn} warning` : 'ok'),
      errorCount: err,
      warningCount: warn,
      raw: p.raw,
      findings: f,
      attrs: [
        { key: 'Property', value: p.name },
        { key: 'Value', value: SECRET_KEY_RE.test(p.name) ? '[REDACTED]' : p.value },
        { key: 'Line', value: String(p.line) },
      ],
    });
  }

  for (const s of settings) {
    const f = findingsFor(s.name).concat(findingsFor(s.scope));
    const err = f.filter((x) => x.severity === 'error').length;
    const warn = f.filter((x) => x.severity === 'warning').length;
    rows.push({
      index: idx++,
      line: s.line,
      name: s.name,
      scope: s.scope,
      kind: 'setting',
      value: s.value,
      security: warn ? 'verbose' : 'config',
      badge: '',
      risk: err ? `${err} error` : (warn ? `${warn} warning` : 'ok'),
      errorCount: err,
      warningCount: warn,
      raw: s.raw,
      findings: f,
      attrs: [
        { key: 'Setting', value: s.name },
        { key: 'Scope', value: s.scope },
        { key: 'Value', value: s.value },
        { key: 'Line', value: String(s.line) },
      ],
    });
  }

  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;

  return {
    meta,
    totalLines: lines.length,
    appenders,
    loggers,
    properties,
    settings,
    findings,
    hygieneItems,
    rows,
    stats: {
      rowCount: rows.length,
      appenderCount: appenders.length,
      loggerCount: loggers.length,
      propertyCount: properties.length,
      hygieneCount: hygieneItems.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function buildAuditMarkdown(entries) {
  const out = ['# Java Logging Security & Hygiene Audit', ''];
  for (const { fileName, parsed } of entries) {
    out.push(`## ${fileName}`);
    out.push('');
    out.push(`- Format: ${parsed.meta.format}`);
    out.push(`- Root level: ${parsed.meta.rootLevel}`);
    out.push(`- Appenders: ${parsed.stats.appenderCount}, Loggers: ${parsed.stats.loggerCount}, Properties: ${parsed.stats.propertyCount}`);
    out.push(`- Findings: ${parsed.stats.findingErrors} errors, ${parsed.stats.findingWarnings} warnings`);
    out.push('');
    if (parsed.findings.length) {
      out.push('| Severity | Rule | Target | Line | Finding |');
      out.push('| --- | --- | --- | ---: | --- |');
      for (const f of parsed.findings) {
        out.push(`| ${f.severity.toUpperCase()} | \`${f.rule}\` | \`${f.target}\` | ${f.line} | ${f.message.replace(/\|/g, '\\|')} |`);
      }
      out.push('');
    } else {
      out.push('No security or hygiene findings detected.');
      out.push('');
    }
  }
  return out.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const out = [
    '# Java Logging Config Diff',
    '',
    `Comparing \`${leftName}\` (${left.meta.format}) vs \`${rightName}\` (${right.meta.format}).`,
    '',
    '| Metric | Left | Right |',
    '| --- | --- | --- |',
    `| Root Level | ${left.meta.rootLevel} | ${right.meta.rootLevel} |`,
    `| Appenders | ${left.stats.appenderCount} | ${right.stats.appenderCount} |`,
    `| Loggers | ${left.stats.loggerCount} | ${right.stats.loggerCount} |`,
    `| Errors | ${left.stats.findingErrors} | ${right.stats.findingErrors} |`,
    `| Warnings | ${left.stats.findingWarnings} | ${right.stats.findingWarnings} |`,
    '',
  ];
  const leftApp = new Set(left.appenders.map((a) => `${a.name} (${a.type})`));
  const rightApp = new Set(right.appenders.map((a) => `${a.name} (${a.type})`));
  const added = [...rightApp].filter((x) => !leftApp.has(x));
  const removed = [...leftApp].filter((x) => !rightApp.has(x));
  out.push('## Appender Changes', '');
  out.push(`- Added: ${added.length ? added.join(', ') : 'none'}`);
  out.push(`- Removed: ${removed.length ? removed.join(', ') : 'none'}`);
  out.push('');
  return out.join('\n');
}

function buildInventoryMarkdown(parsed, fileName) {
  const out = [
    `# Java Logging Inventory: ${fileName}`,
    '',
    `Format: ${parsed.meta.format} | Root Level: ${parsed.meta.rootLevel} | Errors: ${parsed.stats.findingErrors} | Warnings: ${parsed.stats.findingWarnings}`,
    '',
    '| Item | Scope | Kind | Value | Posture | Status | Line |',
    '| --- | --- | --- | --- | --- | --- | ---: |',
  ];
  for (const r of parsed.rows) {
    out.push(`| \`${r.name}\` | ${r.scope} | ${r.kind} | \`${String(r.value).replace(/\|/g, '\\|')}\` | ${r.security} | ${r.risk} | ${r.line} |`);
  }
  out.push('');
  return out.join('\n');
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const lines = ['name,scope,kind,value,security,risk,line'];
  for (const r of parsed.rows) {
    lines.push([r.name, r.scope, r.kind, r.value, r.security, r.risk, r.line].map(csvCell).join(','));
  }
  return `${lines.join('\n')}\n`;
}

module.exports = {
  parseLog4jLogbackConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
};

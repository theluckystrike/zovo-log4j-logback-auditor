# Log4j2 & Logback Auditor for VS Code

Inspect `log4j2.xml`, `log4j2-spring.xml`, `log4j2.yaml`, `log4j2.yml`, `log4j2.properties`, `logback.xml`, `logback-spring.xml` and `logback-test.xml` files in VS Code with zero network calls. Java and Spring logging configs often hide JNDI lookup patterns (`${jndi:...}`), XML external DTD declarations, cleartext socket or syslog appenders, hardcoded SMTP or JDBC passwords, `DEBUG` root loggers, PII pattern fields and file appenders without rotation or retention caps. This extension parses Log4j2 and Logback configs statically in plain JavaScript without running a JVM or cloud services.

![Log4j2 & Logback Auditor showing appenders, loggers, retention settings and security findings](https://github.com/theluckystrike/zovo-log4j-logback-auditor/raw/HEAD/images/screenshot.png)

## What it opens

- Log4j2 XML configs (`log4j2.xml`, `log4j2-spring.xml`).
- Log4j2 YAML and Properties configs (`log4j2.yaml`, `log4j2.yml`, `log4j2.properties`).
- Logback XML configs (`logback.xml`, `logback-spring.xml`, `logback-test.xml`).

## The free part

- Summary bar: shows logging format, root level, appender count, logger count, property count and security findings.
- Config table: lists every parsed appender, logger, property and setting with target, level and risk status.
- Appenders view: lists Console, File, RollingFile, Socket, Syslog, JMS, SMTP and Async appenders with file targets and retention limits.
- Loggers & Properties view: lists root and package loggers with levels, additivity flags and property definitions.
- Hygiene & Findings view: flags JNDI lookups (`${jndi:...}`), XML DTD declarations, cleartext network appenders, hardcoded credentials, sensitive pattern fields, verbose root levels (`DEBUG`/`TRACE`/`ALL`), unrotated file appenders, missing retention caps and hardcoded user paths.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown security and retention audit for one config or a folder, compare two Log4j2 or Logback configs in Markdown, or export Markdown and CSV logging config inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Spring Boot and enterprise Java services often spread appender targets, rolling policies, package logger levels and property substitutions across hundreds of XML or YAML lines. A local auditor puts JNDI risk, network sinks, retention limits and root log levels on one screen without starting the JVM.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-log4j-logback-auditor/](https://vscode.zovo.one/extensions/zovo-log4j-logback-auditor/), browse Open VSX builds at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), check team licensing at [vscode.zovo.one/enterprise/](https://vscode.zovo.one/enterprise/), or view [Zovo Pro](https://vscode.zovo.one/pro/).

Related offline Zovo tools: [Spring & Quarkus Config View](https://open-vsx.org/extension/zovo/zovo-spring-quarkus-config-viewer), [Maven & Gradle Config Viewer](https://open-vsx.org/extension/zovo/zovo-maven-gradle-viewer), [JUnit Test Report Viewer](https://open-vsx.org/extension/zovo/zovo-junit-report-viewer).

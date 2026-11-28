'use strict';
module.exports = {
  prefix: 'zovoLog4jLogback',
  triesKey: 'zovoLog4jLogback.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditLog4jLogbackConfig', title: 'Audit Log4j2 and Logback config', command: 'zovoLog4jLogback.auditLog4jLogbackConfig' },
    { id: 'diffLog4jLogbackConfig', title: 'Compare two Java logging configs', command: 'zovoLog4jLogback.diffLog4jLogbackConfig' },
    { id: 'exportLog4jLogbackInventory', title: 'Export Java logging config report', command: 'zovoLog4jLogback.exportLog4jLogbackInventory' },
  ],
};

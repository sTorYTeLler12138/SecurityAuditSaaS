const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const http = require('http');
const https = require('https');
const crypto = require('crypto');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(helmet());
app.use(cors());
app.use(rateLimit({ windowMs: 15*60*1000, max: 100 }));
app.use(express.json({ limit: '1mb' }));
app.use(express.static(path.join(__dirname, 'public')));
function calcScore(hdrs) {
  var passed = Object.values(hdrs).filter(function(h) { return h.status === 'pass'; }).length;
  return Math.round((passed / Object.keys(hdrs).length) * 100);
}

class SecurityScanEngine {
  constructor() { this.scanCount = 0; this.apiKeyStore = new Map(); }
  validateApiKey(key) {
    if (!key) return false;
    var hash = crypto.createHash('sha256').update(key).digest('hex');
    return this.apiKeyStore.has(hash);
  }
  createApiKey(userId) {
    var key = crypto.randomUUID();
    var hash = crypto.createHash('sha256').update(key).digest('hex');
    this.apiKeyStore.set(hash, { userId: userId, createdAt: new Date().toISOString() });
    return key;
  }
  async checkSecurityHeaders(targetUrl) {
    var checks = {
      'Content-Security-Policy': { severity: 'HIGH', desc: 'Prevent XSS', recommendation: 'Add CSP header' },
      'X-Frame-Options': { severity: 'MEDIUM', desc: 'Prevent clickjacking', recommendation: 'Set X-Frame-Options: DENY' },
      'X-Content-Type-Options': { severity: 'MEDIUM', desc: 'Prevent MIME sniffing', recommendation: 'Set nosniff' },
      'Strict-Transport-Security': { severity: 'HIGH', desc: 'Force HTTPS', recommendation: 'Add HSTS header' },
      'X-XSS-Protection': { severity: 'LOW', desc: 'XSS filter', recommendation: 'Set XSS protection' },
      'Referrer-Policy': { severity: 'LOW', desc: 'Control referrer', recommendation: 'Set Referrer-Policy header' }
    };
    var headers = {};
    try {
      var parsedUrl = new URL(targetUrl);
      var client = parsedUrl.protocol === 'https:' ? https : http;
      var response = await new Promise(function(resolve, reject) {
        var req = client.request({
          hostname: parsedUrl.hostname,
          port: parsedUrl.port || (parsedUrl.protocol === 'https:' ? 443 : 80),
          path: parsedUrl.pathname + parsedUrl.search,
          method: 'GET', timeout: 10000
        }, resolve);
        req.on('error', reject);
        req.on('timeout', function() { req.destroy(); reject(new Error('Timeout')); });
        req.end();
      });
      var entries = Object.entries(checks);
      for (var i = 0; i < entries.length; i++) {
        var h = entries[i][0]; var info = entries[i][1];
        var value = response.headers[h.toLowerCase()];
        headers[h] = Object.assign({}, info, { present: !!value, value: value || 'Not set', status: value ? 'pass' : 'fail' });
      }
    } catch (err) {
      return { error: 'Cannot connect: ' + err.message };
    }
    return { headers: headers, score: calcScore(headers) };
  }
  async discoverPaths(targetUrl, paths) {
    if (!paths) paths = ['/admin','/login','/api','/config','/.env','/robots.txt','/sitemap.xml','/wp-admin','/phpinfo.php','/.git/config','/backup','/test','/debug','/server-status','/wp-login.php'];
    var found = [];
    for (var i = 0; i < paths.length; i++) {
      var pp = paths[i];
      try {
        var testUrl = targetUrl.replace(/\/$/, '') + pp;
        var parsedUrl = new URL(testUrl);
        var client = parsedUrl.protocol === 'https:' ? https : http;
        var response = await new Promise(function(resolve, reject) {
          var req = client.request({
            hostname: parsedUrl.hostname,
            port: parsedUrl.port || (parsedUrl.protocol === 'https:' ? 443 : 80),
            path: parsedUrl.pathname + parsedUrl.search,
            method: 'HEAD', timeout: 5000
          }, resolve);
          req.on('error', reject);
          req.on('timeout', function() { req.destroy(); reject(new Error('Timeout')); });
          req.end();
        });
        if (response.statusCode >= 200 && response.statusCode < 400) {
          found.push({ path: pp, statusCode: response.statusCode, url: testUrl });
        }
      } catch (e) {}
    }
    return { found: found, notFound: [], totalScanned: paths.length };
  }
  detectTechnologies(html) {
    var techs = {};
    var patterns = [
      ['WordPress', /wp-content|wordpress/i],
      ['React', /react-dom/i],
      ['Vue.js', /vue[\s.=]/i],
      ['Angular', /ng-app|ng-controller/i],
      ['jQuery', /jquery[\s.=]/i],
      ['Bootstrap', /bootstrap[\s.=]/i],
      ['PHP', /X-Powered-By: PHP/i],
      ['Django', /csrf_token/i],
      ['Laravel', /laravel/i],
      ['Express', /X-Powered-By: Express/i],
      ['Apache', /Server: Apache/i],
      ['Nginx', /Server: nginx/i]
    ];
    for (var i = 0; i < patterns.length; i++) {
      if (patterns[i][1].test(html)) techs[patterns[i][0]] = true;
    }
    return techs;
  }
  generateReport(results, targetUrl) {
    this.scanCount++;
    var score = (results.score !== undefined) ? results.score : 50;
    var pf = (results.paths && results.paths.found) ? results.paths.found.length : 0;
    var issues = [];
    if (score < 50) issues.push('Critical: Security headers severely missing');
    else if (score < 80) issues.push('Partial: Some security headers missing');
    if (pf > 3) issues.push('Found ' + pf + ' sensitive paths');
    var recs = [];
    if (results.headers && results.headers.headers) {
      var entries = Object.entries(results.headers.headers);
      for (var i = 0; i < entries.length; i++) {
        var h = entries[i][0]; var d = entries[i][1];
        if (d.status === 'fail') recs.push({ priority: d.severity, action: d.recommendation, detail: h });
      }
    }
    if (results.paths && results.paths.found) {
      for (var i = 0; i < results.paths.found.length; i++) {
        var fp = results.paths.found[i];
        if (['/admin','/config','/.env','/.git/config','/backup'].indexOf(fp.path) >= 0) {
          recs.push({ priority: 'HIGH', action: 'Protect or remove sensitive path', detail: fp.url });
        }
      }
    }
    return {
      id: crypto.createHash('md5').update(targetUrl + '-' + Date.now()).digest('hex').substring(0, 12),
      target: targetUrl,
      timestamp: new Date().toISOString(),
      scanNumber: this.scanCount,
      executiveSummary: {
        overallRisk: issues.length > 2 ? 'HIGH' : issues.length > 0 ? 'MEDIUM' : 'LOW',
        issues: issues, score: score,
        message: 'Score: ' + score + '/100' + (issues.length > 0 ? ' - ' + issues.length + ' issues' : ' - Good security')
      },
      securityHeaders: results.headers && results.headers.headers ? results.headers.headers : {},
      discoveredPaths: results.paths || { found: [], notFound: [] },
      technologies: results.technologies || {},
      recommendations: recs,
      riskLevel: score < 30 || pf > 5 ? 'CRITICAL' : score < 50 || pf > 2 ? 'HIGH' : score < 80 ? 'MEDIUM' : 'LOW'
    };
  }
}
var engine = new SecurityScanEngine();

app.get('/health', function(req, res) {
  res.json({ status: 'ok', uptime: process.uptime(), scans: engine.scanCount });
});

app.post('/api/scan', async function(req, res) {
  try {
    var targetUrl = (req.body.url || '').trim();
    var scanType = req.body.scanType || 'full';
    if (!targetUrl) return res.status(400).json({ error: 'Please provide a target URL' });
    var normalizedUrl = targetUrl.startsWith('http') ? targetUrl : 'https://' + targetUrl;
    try { new URL(normalizedUrl); } catch(e) { return res.status(400).json({ error: 'Invalid URL format' }); }
    var results = { headers: {}, score: 0, paths: { found: [], notFound: [] }, technologies: {} };
    if (scanType === 'full' || scanType === 'headers') results.headers = await engine.checkSecurityHeaders(normalizedUrl);
    if (scanType === 'full' || scanType === 'paths') results.paths = await engine.discoverPaths(normalizedUrl);
    if (scanType === 'full' || scanType === 'tech') {
      try { var resp = await fetch(normalizedUrl); var html = await resp.text(); results.technologies = engine.detectTechnologies(html); } catch(e) {}
    }
    if (results.headers && results.headers.score !== undefined) results.score = results.headers.score;
    else if (results.headers && results.headers.headers) results.score = calcScore(results.headers.headers);
    var report = engine.generateReport(results, normalizedUrl);
    res.json({ success: true, scanId: report.id, report: report });
  } catch (err) { res.status(500).json({ error: 'Scan failed: ' + err.message }); }
});
app.post('/api/scan/premium', async function(req, res) {
  try {
    var apiKey = req.headers['x-api-key'];
    if (!engine.validateApiKey(apiKey)) return res.status(401).json({ error: 'Invalid API Key' });
    var targetUrl = (req.body.url || '').trim();
    if (!targetUrl) return res.status(400).json({ error: 'Please provide a target URL' });
    var normalizedUrl = targetUrl.startsWith('http') ? targetUrl : 'https://' + targetUrl;
    try { new URL(normalizedUrl); } catch(e) { return res.status(400).json({ error: 'Invalid URL format' }); }
    var results = {
      headers: await engine.checkSecurityHeaders(normalizedUrl),
      paths: await engine.discoverPaths(normalizedUrl, ['/admin','/login','/api','/config','/.env','/robots.txt','/sitemap.xml','/wp-admin','/phpinfo.php','/.git/config','/backup','/test','/debug','/server-status','/wp-login.php','/administrator','/console','/dashboard','/elmah.axd','/web.config']),
      technologies: {}
    };
    try { var r = await fetch(normalizedUrl); results.technologies = engine.detectTechnologies(await r.text()); } catch(e) {}
    if (results.headers && results.headers.headers) results.score = calcScore(results.headers.headers);
    var report = engine.generateReport(results, normalizedUrl);
    res.json({ success: true, scanId: report.id, report: report, premium: true });
  } catch (err) { res.status(500).json({ error: 'Scan failed: ' + err.message }); }
});

app.post('/api/register', function(req, res) {
  var userId = (req.body.userId || req.body.username || 'user-' + Date.now()).toString();
  var apiKey = engine.createApiKey(userId);
  res.json({ success: true, apiKey: apiKey, message: 'API Key generated successfully' });
});

app.get('/api/stats', function(req, res) {
  res.json({ totalScans: engine.scanCount, apiKeys: engine.apiKeyStore.size, uptime: process.uptime() });
});

app.get('/', function(req, res) {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, '0.0.0.0', function() {
  console.log('SecurityAudit SaaS running on http://localhost:' + PORT);
  console.log('POST /api/scan - Free scan');
  console.log('POST /api/register - Get API key');
});

﻿12436


// Batch scan endpoint
app.post('/api/scan/batch', async function(req, res) {
  var urls = [];
  if (req.body.urls) {
    for (var i = 0; i < req.body.urls.length; i++) {
      if (req.body.urls[i] && typeof req.body.urls[i] === 'string' && req.body.urls[i].trim()) urls.push(req.body.urls[i].trim());
    }
  }
  if (urls.length === 0) return res.status(400).json({ error: 'Please provide at least one valid URL' });
  if (urls.length > 5) return res.status(400).json({ error: 'Maximum 5 URLs per batch' });
  var results = [];
  for (var i = 0; i < urls.length; i++) {
    try {
      var normalizedUrl = urls[i].startsWith('http') ? urls[i] : 'https://' + urls[i];
      new URL(normalizedUrl);
      var scanResults = await engine.checkSecurityHeaders(normalizedUrl);
      var score = 50;
      if (scanResults.score !== undefined) score = scanResults.score;
      else if (scanResults.headers) score = calcScore(scanResults.headers);
      results.push({ url: normalizedUrl, success: true, score: score });
    } catch(e) {
      results.push({ url: urls[i], success: false, error: e.message });
    }
  }
  res.json({ success: true, total: urls.length, scanned: results.filter(function(r){return r.success;}).length, results: results });
});

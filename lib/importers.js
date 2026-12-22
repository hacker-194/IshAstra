import crypto from 'node:crypto';
import { canonicalJson } from './audit_chain.js';

const MAX_IMPORT_BYTES = 2 * 1024 * 1024;
const MAX_IMPORT_FINDINGS = 500;
const SEVERITY_MAP = {
  critical: 'critical',
  high: 'high',
  error: 'high',
  medium: 'medium',
  warning: 'medium',
  warn: 'medium',
  low: 'low',
  note: 'low',
  info: 'info',
  informational: 'info',
  none: 'info',
};

function sha256(content) {
  return crypto.createHash('sha256').update(String(content)).digest('hex');
}

function normalizeSeverity(raw) {
  const key = String(raw || 'info').trim().toLowerCase();
  return SEVERITY_MAP[key] || 'info';
}

function buildNormalizedFinding({
  sourceTool,
  sourceFileSha256,
  ruleId,
  title,
  severity,
  asset,
  description = '',
  cwe = null,
  remediation = '',
  rawEvidence = {},
  tenantId,
}) {
  const cleanAsset = String(asset || 'imported-target').trim().slice(0, 300);
  const cleanRule = String(ruleId || title || 'finding').trim().slice(0, 120);
  const fingerprint = `imp_${sha256(`${tenantId}|${sourceTool}|${cleanRule}|${cleanAsset}`).slice(0, 16)}`;
  const evidenceHash = sha256(canonicalJson({
    source_tool: sourceTool,
    rule_id: cleanRule,
    asset: cleanAsset,
    severity: normalizeSeverity(severity),
    evidence: rawEvidence,
  }));
  const now = Math.floor(Date.now() / 1000);
  return {
    fingerprint,
    tenant_id: tenantId,
    source_tool: sourceTool,
    source_file_sha256: sourceFileSha256,
    rule_id: cleanRule,
    title: String(title || cleanRule).trim().slice(0, 200),
    severity: normalizeSeverity(severity),
    asset: cleanAsset,
    description: String(description || '').trim().slice(0, 2000),
    cwe: cwe ? String(cwe).trim().slice(0, 40) : null,
    remediation: String(remediation || '').trim().slice(0, 1000),
    evidence: rawEvidence,
    evidence_hash: evidenceHash,
    status: 'open',
    verification: 'imported',
    retest_history: [],
    created_at: now,
    updated_at: now,
  };
}

function parseXmlAttr(attrText, name) {
  const re = new RegExp(`${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, 'i');
  const m = re.exec(attrText);
  return m ? decodeXmlEntities(m[1] ?? m[2] ?? '') : '';
}

function decodeXmlEntities(str) {
  return String(str || '')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&');
}

export function parseNucleiResults(rawText, { tenantId, fileSha256 }) {
  const trimmed = rawText.trim();
  let rows;
  if (trimmed.startsWith('[')) {
    const parsed = JSON.parse(trimmed);
    rows = Array.isArray(parsed) ? parsed : [];
  } else if (trimmed.startsWith('{') && !trimmed.includes('\n{')) {
    rows = [JSON.parse(trimmed)];
  } else {
    rows = trimmed.split(/\r?\n/).filter((l) => l.trim()).map((line) => JSON.parse(line));
  }

  return rows.slice(0, MAX_IMPORT_FINDINGS).map((row) => {
    const info = row?.info || {};
    const cweList = info?.classification?.['cwe-id'];
    return buildNormalizedFinding({
      sourceTool: 'nuclei',
      sourceFileSha256: fileSha256,
      ruleId: row['template-id'] || row.templateID || info.name || 'nuclei-template',
      title: info.name || row['template-id'] || 'Nuclei Finding',
      severity: info.severity || 'info',
      asset: row['matched-at'] || row.host || row.url || 'unknown-host',
      description: info.description || '',
      cwe: Array.isArray(cweList) ? cweList[0] : (cweList || null),
      remediation: info.remediation || '',
      rawEvidence: {
        template_id: row['template-id'] || null,
        matcher_name: row['matcher-name'] || null,
        matched_at: row['matched-at'] || row.host || null,
        extracted_results: Array.isArray(row['extracted-results']) ? row['extracted-results'].slice(0, 10) : [],
      },
      tenantId,
    });
  });
}

export function parseNmapXml(rawXml, { tenantId, fileSha256 }) {
  if (/<!\s*(DOCTYPE|ENTITY)/i.test(rawXml)) {
    throw new Error('XML DOCTYPE/ENTITY declarations are rejected for XXE protection');
  }
  const findings = [];
  const hostRe = /<host\b[^>]*>([\s\S]*?)<\/host>/gi;
  let hostMatch;
  while ((hostMatch = hostRe.exec(rawXml)) && findings.length < MAX_IMPORT_FINDINGS) {
    const hostBody = hostMatch[1];
    const addrMatch = /<address\b([^>]*)\/?>/i.exec(hostBody);
    const addr = addrMatch ? parseXmlAttr(addrMatch[1], 'addr') : 'unknown-host';
    const hostnameMatch = /<hostname\b([^>]*)\/?>/i.exec(hostBody);
    const hostLabel = (hostnameMatch && parseXmlAttr(hostnameMatch[1], 'name')) || addr;

    const portRe = /<port\b([^>]*)>([\s\S]*?)<\/port>/gi;
    let portMatch;
    while ((portMatch = portRe.exec(hostBody)) && findings.length < MAX_IMPORT_FINDINGS) {
      const portAttrs = portMatch[1];
      const portBody = portMatch[2];
      const stateMatch = /<state\b([^>]*)\/?>/i.exec(portBody);
      const state = stateMatch ? parseXmlAttr(stateMatch[1], 'state') : '';
      if (state !== 'open') continue;

      const portId = parseXmlAttr(portAttrs, 'portid');
      const protocol = parseXmlAttr(portAttrs, 'protocol') || 'tcp';
      const serviceMatch = /<service\b([^>]*)\/?>/i.exec(portBody);
      const serviceName = serviceMatch ? parseXmlAttr(serviceMatch[1], 'name') : 'unknown';
      const product = serviceMatch ? parseXmlAttr(serviceMatch[1], 'product') : '';
      const version = serviceMatch ? parseXmlAttr(serviceMatch[1], 'version') : '';

      const highRiskPort = ['21', '23', '445', '3389', '5432', '6379', '27017'].includes(portId);
      findings.push(buildNormalizedFinding({
        sourceTool: 'nmap',
        sourceFileSha256: fileSha256,
        ruleId: `open-port-${protocol}-${portId}`,
        title: `Open ${protocol.toUpperCase()} port ${portId} (${serviceName})`,
        severity: highRiskPort ? 'medium' : 'info',
        asset: `${hostLabel}:${portId}`,
        description: `Nmap discovered open port ${portId}/${protocol} running ${[serviceName, product, version].filter(Boolean).join(' ')}.`,
        remediation: highRiskPort
          ? 'Restrict exposure of administrative/database ports behind VPN or firewall allowlists.'
          : 'Confirm the exposed service is required and patched.',
        rawEvidence: { address: addr, hostname: hostLabel, port: Number(portId) || portId, protocol, state, service: serviceName, product, version },
        tenantId,
      }));
    }
  }
  return findings;
}

export function parseZapJson(rawText, { tenantId, fileSha256 }) {
  const doc = JSON.parse(rawText);
  const sites = Array.isArray(doc?.site) ? doc.site : (Array.isArray(doc?.alerts) ? [{ '@name': doc.siteName || 'zap-site', alerts: doc.alerts }] : []);
  const findings = [];
  const riskToSeverity = { '3': 'high', '2': 'medium', '1': 'low', '0': 'info' };

  for (const site of sites) {
    const siteName = site['@name'] || site.name || 'zap-target';
    const alerts = Array.isArray(site.alerts) ? site.alerts : [];
    for (const alert of alerts) {
      if (findings.length >= MAX_IMPORT_FINDINGS) break;
      const firstUri = alert?.instances?.[0]?.uri || siteName;
      const cweId = alert.cweid && alert.cweid !== '-1' && alert.cweid !== '0' ? `CWE-${alert.cweid}` : null;
      findings.push(buildNormalizedFinding({
        sourceTool: 'zap',
        sourceFileSha256: fileSha256,
        ruleId: alert.pluginid || alert.alertRef || alert.name || 'zap-alert',
        title: alert.alert || alert.name || 'ZAP Alert',
        severity: riskToSeverity[String(alert.riskcode)] || String(alert.riskdesc || '').split(' ')[0] || 'info',
        asset: firstUri,
        description: String(alert.desc || '').replace(/<[^>]+>/g, ''),
        cwe: cweId,
        remediation: String(alert.solution || '').replace(/<[^>]+>/g, ''),
        rawEvidence: {
          plugin_id: alert.pluginid || null,
          confidence: alert.confidence || null,
          instances_count: Array.isArray(alert.instances) ? alert.instances.length : 0,
          sample_uri: firstUri,
        },
        tenantId,
      }));
    }
  }
  return findings;
}

export function parseSarifJson(rawText, { tenantId, fileSha256 }) {
  const doc = JSON.parse(rawText);
  if (!Array.isArray(doc?.runs)) {
    throw new Error('Invalid SARIF document: missing runs array');
  }
  const findings = [];
  for (const run of doc.runs) {
    const rulesById = new Map();
    for (const rule of run?.tool?.driver?.rules || []) {
      if (rule?.id) rulesById.set(rule.id, rule);
    }
    for (const result of run?.results || []) {
      if (findings.length >= MAX_IMPORT_FINDINGS) break;
      const ruleId = result.ruleId || 'sarif-rule';
      const rule = rulesById.get(ruleId) || {};
      const loc = result?.locations?.[0]?.physicalLocation?.artifactLocation?.uri
        || result?.locations?.[0]?.logicalLocations?.[0]?.fullyQualifiedName
        || 'sarif-artifact';
      const severity = result.level || rule?.defaultConfiguration?.level || rule?.properties?.severity || 'warning';
      const tags = Array.isArray(rule?.properties?.tags) ? rule.properties.tags : [];
      const cweTag = tags.find((t) => /CWE-\d+/i.test(String(t))) || null;

      findings.push(buildNormalizedFinding({
        sourceTool: 'sarif',
        sourceFileSha256: fileSha256,
        ruleId,
        title: rule?.shortDescription?.text || result?.message?.text || ruleId,
        severity,
        asset: loc,
        description: result?.message?.text || rule?.fullDescription?.text || '',
        cwe: cweTag,
        remediation: rule?.help?.text || '',
        rawEvidence: {
          tool_name: run?.tool?.driver?.name || 'sarif',
          rule_id: ruleId,
          location: loc,
          partial_fingerprints: result.partialFingerprints || {},
        },
        tenantId,
      }));
    }
  }
  return findings;
}

export function importScannerResults({ format, content, tenantId = 'default' }) {
  const raw = typeof content === 'string' ? content : JSON.stringify(content ?? '');
  if (!raw.trim()) {
    return { ok: false, status: 400, detail: 'Import payload content is empty' };
  }
  if (Buffer.byteLength(raw, 'utf8') > MAX_IMPORT_BYTES) {
    return { ok: false, status: 413, detail: 'Import payload exceeds 2MB limit' };
  }
  const sourceFileSha256 = sha256(raw);
  const fmt = String(format || '').trim().toLowerCase();

  try {
    let items = [];
    if (fmt === 'nuclei') items = parseNucleiResults(raw, { tenantId, fileSha256: sourceFileSha256 });
    else if (fmt === 'nmap' || fmt === 'nmap-xml') items = parseNmapXml(raw, { tenantId, fileSha256: sourceFileSha256 });
    else if (fmt === 'zap' || fmt === 'owasp-zap') items = parseZapJson(raw, { tenantId, fileSha256: sourceFileSha256 });
    else if (fmt === 'sarif') items = parseSarifJson(raw, { tenantId, fileSha256: sourceFileSha256 });
    else {
      return { ok: false, status: 400, detail: `Unsupported format '${fmt}'. Use nuclei, nmap, zap, or sarif.` };
    }
    return {
      ok: true,
      format: fmt === 'nmap-xml' ? 'nmap' : (fmt === 'owasp-zap' ? 'zap' : fmt),
      source_file_sha256: sourceFileSha256,
      count: items.length,
      items,
    };
  } catch (err) {
    return { ok: false, status: 400, detail: `Failed to parse ${fmt} results: ${err?.message || 'invalid format'}` };
  }
}

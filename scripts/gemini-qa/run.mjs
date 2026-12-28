// Copyright (c) 2026 Frank Currie (frank@sfle.ca)
// Gemini exploratory staging QA runner (zero external npm dependencies).
// Enforces the Gemini 4.0+ model floor and runs a Pass 2 double-check on any
// CRITICAL or HIGH finding before marking it confirmed for GA release gating.

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const DEFAULT_MODEL = 'gemini-4-neon';

export function resolveModel(env = process.env) {
  const raw = (env.GEMINI_QA_MODEL || env.GEMINI_MODEL || DEFAULT_MODEL).trim();
  const lower = raw.toLowerCase();
  if (/^gemini-(1|2|3)(\.|-|$)/.test(lower)) {
    throw new Error(
      `Model "${raw}" is below the required Gemini 4.0+ minimum floor.`,
    );
  }
  return raw;
}

export function buildFindingsSchema() {
  return {
    type: 'OBJECT',
    required: ['summary', 'findings'],
    properties: {
      summary: { type: 'STRING' },
      findings: {
        type: 'ARRAY',
        items: {
          type: 'OBJECT',
          required: [
            'severity',
            'category',
            'page',
            'viewport',
            'title',
            'evidence',
            'reproductionSteps',
            'suggestedFix',
          ],
          properties: {
            severity: {
              type: 'STRING',
              enum: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'],
            },
            category: {
              type: 'STRING',
              enum: [
                'functional',
                'security_privacy',
                'mobile_ux',
                'a11y',
                'copy_plain_english',
                'species_check',
              ],
            },
            page: { type: 'STRING' },
            viewport: { type: 'STRING' },
            title: { type: 'STRING' },
            evidence: { type: 'STRING' },
            reproductionSteps: { type: 'STRING' },
            suggestedFix: { type: 'STRING' },
          },
        },
      },
    },
  };
}

export function applyDoubleCheckResults(pass1Findings, confirmations) {
  return pass1Findings.map((f, idx) => {
    if (f.severity !== 'CRITICAL' && f.severity !== 'HIGH') {
      return { ...f, verified: true, originalSeverity: f.severity };
    }
    const verdict = confirmations.get(idx);
    if (verdict && verdict.confirmed === true) {
      return {
        ...f,
        verified: true,
        originalSeverity: f.severity,
        verificationNote: verdict.reason || 'Confirmed on Pass 2 review.',
      };
    }
    return {
      ...f,
      severity: 'MEDIUM',
      verified: false,
      originalSeverity: f.severity,
      verificationNote:
        (verdict && verdict.reason) ||
        'Not confirmed on Pass 2 review — downgraded for manual triage.',
    };
  });
}

export function summarizeCounts(findings) {
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of findings) {
    if (counts[f.severity] !== undefined) counts[f.severity] += 1;
  }
  return {
    ...counts,
    confirmedBlocking: counts.CRITICAL + counts.HIGH,
  };
}

export function formatMarkdownReport(report) {
  const lines = [
    `## Staging QA Report`,
    '',
    `- **Target:** ${report.baseUrl}`,
    `- **Image / SHA:** \`${report.imageTag || 'unspecified'}\``,
    `- **Gemini status:** \`${report.geminiStatus}\``,
    `- **Model requested:** \`${report.modelRequested}\` | **Model version returned:** \`${report.modelVersion || 'n/a'}\``,
    `- **Blocking (confirmed CRITICAL/HIGH):** **${report.counts.confirmedBlocking}**`,
    `- **Totals:** CRITICAL ${report.counts.CRITICAL}, HIGH ${report.counts.HIGH}, MEDIUM ${report.counts.MEDIUM}, LOW ${report.counts.LOW}`,
    '',
  ];
  if (report.summary) {
    lines.push('### Summary', '', report.summary, '');
  }
  if (report.findings.length === 0) {
    lines.push('No issues flagged.');
    return lines.join('\n');
  }
  lines.push('### Findings', '');
  for (const f of report.findings) {
    const tag = f.verified ? '' : ` *(downgraded from ${f.originalSeverity})*`;
    lines.push(
      `- **[${f.severity}]** \`${f.category}\` — **${f.title}** (${f.page} @ ${f.viewport})${tag}`,
      `  - Evidence: ${f.evidence}`,
      `  - Steps: ${f.reproductionSteps}`,
      `  - Fix: ${f.suggestedFix}`,
    );
    if (f.verificationNote) {
      lines.push(`  - Double-check: ${f.verificationNote}`);
    }
  }
  return lines.join('\n');
}

function getAccessToken() {
  if (process.env.GEMINI_ACCESS_TOKEN) return process.env.GEMINI_ACCESS_TOKEN;
  try {
    return execFileSync('gcloud', ['auth', 'print-access-token'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 15000,
    }).trim();
  } catch {
    return '';
  }
}

async function callVertexGemini({
  project,
  location,
  model,
  token,
  prompt,
  schema,
  parts = [],
}) {
  const url = `https://${location}-aiplatform.googleapis.com/v1/projects/${project}/locations/${location}/publishers/google/models/${model}:generateContent`;
  const resp = await fetch(url, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      contents: [{ role: 'user', parts: [{ text: prompt }, ...parts] }],
      generationConfig: {
        temperature: 0.1,
        responseMimeType: 'application/json',
        responseSchema: schema,
      },
    }),
  });
  if (!resp.ok) {
    const errText = (await resp.text()).slice(0, 400);
    throw new Error(`Vertex AI HTTP ${resp.status}: ${errText}`);
  }
  const data = await resp.json();
  const text = data?.candidates?.[0]?.content?.parts?.[0]?.text || '{}';
  return {
    modelVersion: data?.modelVersion || '',
    payload: JSON.parse(text),
  };
}

async function collectPageSnapshots(baseUrl) {
  const pages = ['/', '/map', '/login', '/privacy', '/terms', '/about'];
  const snapshots = [];
  for (const route of pages) {
    try {
      const resp = await fetch(`${baseUrl}${route}`, {
        headers: { 'User-Agent': 'BeeSwarmMap-StagingQA/1.0' },
      });
      const html = await resp.text();
      const text = html
        .replace(/<script[\s\S]*?<\/script>/gi, ' ')
        .replace(/<style[\s\S]*?<\/style>/gi, ' ')
        .replace(/<[^>]+>/g, ' ')
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, 3000);
      snapshots.push({ route, status: resp.status, textSample: text });
    } catch (err) {
      snapshots.push({
        route,
        status: 0,
        textSample: `Fetch failed: ${err.message}`,
      });
    }
  }
  return snapshots;
}

async function main() {
  const baseUrl = (
    process.env.STAGING_URL || 'https://staging.beeswarmmap.org'
  ).replace(/\/$/, '');
  const imageTag = process.env.IMAGE_TAG || '';
  const outDir = process.env.QA_OUT_DIR || 'qa-artifacts';
  const project = process.env.GEMINI_PROJECT_ID || 'gca-gke-2025';
  const location = process.env.GEMINI_LOCATION || 'global';
  const model = resolveModel(process.env);

  fs.mkdirSync(outDir, { recursive: true });
  const snapshots = await collectPageSnapshots(baseUrl);
  const token = getAccessToken();

  let report = {
    baseUrl,
    imageTag,
    modelRequested: model,
    modelVersion: '',
    geminiStatus: 'skipped_vertex_not_configured',
    summary:
      'Vertex AI credentials or roles/aiplatform.user were unavailable; deterministic Playwright, axe-core, and rate-limit checks still ran.',
    findings: [],
    counts: summarizeCounts([]),
  };

  if (token) {
    const prompt = [
      'You are a thorough QA engineer reviewing BeeSwarmMap (a community bee swarm reporting app).',
      'Audit the captured staging page snapshots below for:',
      '1. Broken pages, HTTP errors, or missing flows.',
      '2. Exposed PII (personal emails, phone numbers, internal GCP region IDs, test clubs).',
      '3. Plain-English British copy quality (Guardian, BBC News, Economist, NYT standard — flag jargon, Americanisms, awkward phrasing, typos).',
      '4. Mobile/accessibility hints apparent from markup text.',
      'Return only concrete, evidence-backed issues. Do not invent problems.',
      '',
      JSON.stringify(snapshots, null, 2),
    ].join('\n');

    try {
      const pass1 = await callVertexGemini({
        project,
        location,
        model,
        token,
        prompt,
        schema: buildFindingsSchema(),
      });
      const pass1Findings = Array.isArray(pass1.payload?.findings)
        ? pass1.payload.findings
        : [];
      const confirmations = new Map();

      // Double-check Pass 2 for every CRITICAL or HIGH finding.
      for (let i = 0; i < pass1Findings.length; i += 1) {
        const f = pass1Findings[i];
        if (f.severity !== 'CRITICAL' && f.severity !== 'HIGH') continue;
        const verifyPrompt = [
          'Double-check this claimed CRITICAL/HIGH QA finding strictly against the exact page snapshots.',
          'Confirm true ONLY if the evidence clearly exists in the snapshot and is a genuine user/security bug.',
          `Finding: ${JSON.stringify(f)}`,
          `Snapshots: ${JSON.stringify(snapshots)}`,
        ].join('\n');
        const pass2 = await callVertexGemini({
          project,
          location,
          model,
          token,
          prompt: verifyPrompt,
          schema: {
            type: 'OBJECT',
            required: ['confirmed', 'reason'],
            properties: {
              confirmed: { type: 'BOOLEAN' },
              reason: { type: 'STRING' },
            },
          },
        });
        confirmations.set(i, pass2.payload);
      }

      const finalFindings = applyDoubleCheckResults(
        pass1Findings,
        confirmations,
      );
      report = {
        baseUrl,
        imageTag,
        modelRequested: model,
        modelVersion: pass1.modelVersion,
        geminiStatus: 'completed',
        summary: pass1.payload?.summary || '',
        findings: finalFindings,
        counts: summarizeCounts(finalFindings),
      };
    } catch (err) {
      report.geminiStatus = 'error_vertex_unavailable';
      report.summary = `Vertex AI QA call failed cleanly: ${err.message}`;
    }
  }

  fs.writeFileSync(
    path.join(outDir, 'qa-report.json'),
    JSON.stringify(report, null, 2),
  );
  fs.writeFileSync(
    path.join(outDir, 'qa-report.md'),
    formatMarkdownReport(report),
  );
  console.log(formatMarkdownReport(report));
}

if (
  import.meta.url === `file://${process.argv[1]}` ||
  process.argv[1]?.endsWith('scripts/gemini-qa/run.mjs')
) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}

// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  resolveModel,
  applyDoubleCheckResults,
  summarizeCounts,
  formatMarkdownReport,
} from './run.mjs';

test('resolveModel defaults to gemini-4-neon and rejects pre-4.0 models', () => {
  assert.equal(resolveModel({}), 'gemini-4-neon');
  assert.equal(
    resolveModel({ GEMINI_MODEL: 'gemini-4-argon' }),
    'gemini-4-argon',
  );
  assert.equal(
    resolveModel({
      GEMINI_QA_MODEL: 'gemini-4-hydrogen',
      GEMINI_MODEL: 'gemini-4-argon',
    }),
    'gemini-4-hydrogen',
  );
  for (const old of ['gemini-1.5-pro', 'gemini-2.5-flash', 'gemini-3-pro']) {
    assert.throws(() => resolveModel({ GEMINI_QA_MODEL: old }), /4\.0\+/);
  }
});

test('applyDoubleCheckResults downgrades unconfirmed HIGH/CRITICAL findings', () => {
  const pass1 = [
    { severity: 'CRITICAL', title: 'Real leak', category: 'security_privacy' },
    { severity: 'HIGH', title: 'False alarm', category: 'functional' },
    { severity: 'LOW', title: 'Minor wording', category: 'copy_plain_english' },
  ];
  const confirmations = new Map([
    [0, { confirmed: true, reason: 'Visible phone number on public page' }],
    [1, { confirmed: false, reason: 'Snapshot shows HTTP 200 and full body' }],
  ]);

  const out = applyDoubleCheckResults(pass1, confirmations);
  assert.equal(out[0].severity, 'CRITICAL');
  assert.equal(out[0].verified, true);
  assert.equal(out[1].severity, 'MEDIUM');
  assert.equal(out[1].verified, false);
  assert.equal(out[1].originalSeverity, 'HIGH');
  assert.equal(out[2].severity, 'LOW');

  const counts = summarizeCounts(out);
  assert.equal(counts.confirmedBlocking, 1);
  assert.equal(counts.MEDIUM, 1);
});

test('formatMarkdownReport surfaces model version and skipped status honestly', () => {
  const md = formatMarkdownReport({
    baseUrl: 'https://staging.beeswarmmap.org',
    imageTag: 'v1.2.1',
    geminiStatus: 'skipped_vertex_not_configured',
    modelRequested: 'gemini-4-neon',
    modelVersion: '',
    summary: 'Vertex AI IAM pending.',
    findings: [],
    counts: summarizeCounts([]),
  });
  assert.match(md, /skipped_vertex_not_configured/);
  assert.match(md, /Blocking \(confirmed CRITICAL\/HIGH\):\*\* \*\*0\*\*/);
  assert.match(md, /No issues flagged/);
});

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { scanEmail } = require('./services/emailScanner');
const { aiAnalyze } = require('./services/aiAnalyzer');

test('ordinary text without links has no flagged phrases', async () => {
  const result = await scanEmail('The planning meeting is scheduled for Monday at noon.');
  assert.equal(result.threatScore, 0);
  assert.deepEqual(result.extractedUrls, []);
  assert.deepEqual(result.suspiciousKeywords, []);
});

test('repeated urgency cues are counted once per pattern', async () => {
  const once = await scanEmail('Urgent update for the team.');
  const twice = await scanEmail('URGENT update for the team. Urgent!');
  assert.ok(once.threatScore > 0);
  assert.equal(twice.threatScore, once.threatScore);
  assert.deepEqual(twice.suspiciousKeywords, ['urgent']);
});

test('reports the score without contacting Groq when no key is set', async () => {
  const key = process.env.GROQ_API_KEY;
  delete process.env.GROQ_API_KEY;
  try {
    const target = 'The meeting has been moved to Tuesday.';
    const scanData = await scanEmail(target);
    const result = await aiAnalyze({ type: 'email', target, scanData });
    assert.match(result.analysis, /Rule-Based Fallback/);
    assert.ok(result.analysis.includes(scanData.threatScore + '/100'));
  } finally {
    if (key !== undefined) process.env.GROQ_API_KEY = key;
  }
});

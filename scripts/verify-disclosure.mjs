import assert from 'node:assert/strict';

export function verifyDisclosure(manifest, packedText, reviewedText) {
  assert.equal(manifest.contentPolicy?.class, 'dual-use', 'Missing npm dual-use declaration');
  assert.ok(reviewedText.trim(), 'The reviewed DISCLOSURE must contain text');
  assert.equal(packedText, reviewedText, 'Packed DISCLOSURE differs from reviewed source');
}

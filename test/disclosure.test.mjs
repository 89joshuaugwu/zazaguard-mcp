import assert from 'node:assert/strict';
import {test} from 'node:test';
import {verifyDisclosure} from '../scripts/verify-disclosure.mjs';

const declared = {contentPolicy: {class: 'dual-use'}};
const reviewed = 'Authorized security research.\n';

test('release verification requires the packed dual-use declaration', () => {
  for (const manifest of [{}, {contentPolicy: {}}, {contentPolicy: {class: 'other'}}]) {
    assert.throws(() => verifyDisclosure(manifest, reviewed, reviewed), /declaration/);
  }
});

test('release verification requires the exact nonblank reviewed disclosure', () => {
  assert.throws(() => verifyDisclosure(declared, '  \n', '  \n'), /contain text/);
  for (const text of ['', 'Different disclosure', reviewed.trimEnd()]) {
    assert.throws(() => verifyDisclosure(declared, text, reviewed), /differs/);
  }
  verifyDisclosure(declared, reviewed, reviewed);
});

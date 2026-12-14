import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
const yml=readFileSync('actions/verify/action.yml','utf8');
assert.match(yml,/retention-days: 30/);
assert.doesNotMatch(yml,/repository_dispatch|workflow_dispatch|secrets\./);
assert.match(yml,/go build/);
console.log('UNIMATRIX_PROJECT_ACTION_CONTROLS '+JSON.stringify({source:process.env.GITHUB_SHA,status:'passed',scope:'workflow ownership controls; Go refusal tests run separately'}));

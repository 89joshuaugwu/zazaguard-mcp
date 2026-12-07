import {rules,sample} from '../lib/engine.mjs';
import {VERSION} from '../lib/version.mjs';
process.stdout.write(JSON.stringify({version:VERSION,rules,samples:Object.fromEntries(['mcp','privacy','quantum','database','payment','upload'].map(k=>[k,sample(k)]))},null,2)+'\n');

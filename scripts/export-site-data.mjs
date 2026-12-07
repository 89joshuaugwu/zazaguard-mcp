import {rules,sample} from '../lib/engine.mjs';
process.stdout.write(JSON.stringify({version:'0.2.0-rc.1',rules,samples:Object.fromEntries(['mcp','privacy','quantum','database','payment','upload'].map(k=>[k,sample(k)]))},null,2)+'\n');

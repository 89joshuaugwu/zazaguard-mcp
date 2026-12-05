import {rules,sample} from '../lib/engine.mjs';
process.stdout.write(JSON.stringify({version:'0.1.0-rc.1',rules,samples:Object.fromEntries(['mcp','privacy','quantum'].map(k=>[k,sample(k)]))},null,2)+'\n');

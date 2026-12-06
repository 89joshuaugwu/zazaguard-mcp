// Dedicated, single-request process. Its cwd never changes the CLI or MCP server.
import fs from 'node:fs/promises';
import {discoverInRoot} from './project.mjs';

const [root,dev,ino,birth]=process.argv.slice(2);
const auth={root,dev:BigInt(dev),ino:BigInt(ino),birth:BigInt(birth)};
try {
 const report=await discoverInRoot(auth,async (directory,expected)=>{
  process.chdir(directory);
  const held=await fs.stat('.',{bigint:true});
  if(held.dev!==expected.dev||held.ino!==expected.ino||held.birthtimeNs!==expected.birthtimeNs)throw Error();
  return '.';
 });
 process.stdout.write(JSON.stringify(report));
} catch {
 process.exitCode=1;
}

// Inspect only literal, single-line Codex MCP configuration. Unsupported syntax
// produces an omission. Never evaluate environment interpolation or print values.
const quoted=/"(?:\\.|[^"\\])*"|'[^']*'/g;
function literal(value){
 if(/^'(?:[^']*)'$/.test(value))return value.slice(1,-1);
 if(/^"(?:\\.|[^"\\])*"$/.test(value))return JSON.parse(value);
 if(value==='true'||value==='false')return value==='true';
 if(value.startsWith('[')&&value.endsWith(']')){
  const inside=value.slice(1,-1).trim();
  if(!inside)return [];
  const list=[];let end=0;
  for(const m of inside.matchAll(quoted)){
   if(inside.slice(end,m.index).trim()!==(list.length?',':''))throw Error();
   list.push(literal(m[0]));end=m.index+m[0].length;
  }
  if(!list.length||!/^\s*,?\s*$/.test(inside.slice(end)))throw Error();
  return list;
 }
 throw Error();
}
export function codexConfig(text,skip){
 const servers=Object.create(null),global=Object.create(null),tables=new Set();
 let target=global;
 if(/"""|'''/.test(text)){skip('Multiline TOML strings are outside the config inspector.');return {};}
 for(const raw of text.split(/\r?\n/)){
  const row=raw.replace(/"(?:\\.|[^"\\])*"|'[^']*'|#.*/g,m=>m.startsWith('#')?'':m).trim();
  if(!row)continue;
  if(row.startsWith('[')){
   target=null;
   const table=/^\[mcp_servers\.(?:"([\w-]{1,80})"|'([\w-]{1,80})'|([\w-]{1,80}))(?:\.(env|http_headers))?\]$/.exec(row);
   if(!table){if(row.startsWith('[mcp_servers'))skip('Unsupported TOML MCP table.');continue;}
   const id=table[1]??table[2]??table[3],part=table[4],key=id+'/'+(part??'');
   if(tables.has(key)){skip('Duplicate TOML table.');return {};}
   tables.add(key);
   const server=servers[id]??=Object.create(null);
   if(part&&Object.hasOwn(server,part)){skip('Conflicting TOML key and table.');return {};}
   target=part?(server[part]=Object.create(null)):server;
   continue;
  }
  if(!target)continue;
  const assignment=/^([\w-]+)\s*=\s*(.*)$/.exec(row);
  if(!assignment){skip('Unsupported TOML assignment.');continue;}
  const [,key,value]=assignment;
  if(target===global&&!['approval_policy','sandbox_mode'].includes(key))continue;
  if(Object.hasOwn(target,key)){skip('Duplicate TOML key.');return {};}
  try{target[key]=literal(value);}catch{skip('Unsupported TOML value, including multiline arrays and inline tables.');}
 }
 for(const s of Object.values(servers))if(!s.command&&!s.url)skip('TOML MCP entry has no recognized launcher or endpoint.');
 return {mcpServers:servers,...global};
}

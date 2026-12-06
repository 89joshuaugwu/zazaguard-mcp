import {test} from 'node:test';
import assert from 'node:assert/strict';
import {inventoryFile,matchInventory} from '../lib/inventory.mjs';
const cases=[
 ['package-lock.json',JSON.stringify({lockfileVersion:3,packages:{'node_modules/demo':{version:'1.0.0'}}}),'npm','demo','1.0.0'],
 ['pnpm-lock.yaml',"lockfileVersion: '9.0'\npackages:\n  demo@1.0.0:\n    resolution: {}\nsnapshots:\n  demo@1.0.0: {}",'npm','demo','1.0.0'],
 ['yarn.lock','demo@^1.0.0:\n  version "1.0.0"\n  resolved "https://example.invalid/demo.tgz"','npm','demo','1.0.0'],
 ['requirements.txt','Demo_Name==1.0.0\nother>=1.0','PyPI','demo-name','1.0.0'],
 ['Cargo.lock','[[package]]\nname = "demo"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"','crates.io','demo','1.0.0'],
 ['go.sum','example.invalid/demo v1.0.0 h1:abcd=\nexample.invalid/demo v1.0.0/go.mod h1:abcd=','Go','example.invalid/demo','v1.0.0'],
 ['composer.lock',JSON.stringify({packages:[{name:'demo/package',version:'1.0.0'}]}),'Packagist','demo/package','1.0.0'],
 ['pom.xml','<project><dependencies><dependency><groupId>org.demo</groupId><artifactId>demo</artifactId><version>1.0.0</version></dependency></dependencies></project>','Maven','org.demo:demo','1.0.0']
];
for(const [name,source,ecosystem,pkg,version] of cases)test('inventory and exact matching '+name,()=>{
 const inventory=inventoryFile(name,source);assert.equal(inventory.items.length,1);
 assert.deepEqual([inventory.items[0].ecosystem,inventory.items[0].name,inventory.items[0].version],[ecosystem,pkg,version]);
 const record={id:'TEST-1',affected:[{package:{ecosystem,name:pkg},versions:[version]}]};
 assert.equal(matchInventory(inventory,[record]).findings.length,1);
 assert.equal(matchInventory(inventory,[{...record,affected:[{package:{ecosystem,name:pkg},versions:['9.9.9']}]}]).findings.length,0);
});
test('unsupported structures and ranges are explicit',()=>{
 assert.throws(()=>inventoryFile('pnpm-lock.yaml',"lockfileVersion: '6.0'"));
 assert.throws(()=>inventoryFile('pom.xml','<!DOCTYPE project SYSTEM "https://example.invalid">'));
 const i=inventoryFile('requirements.txt','example>=1.0');assert.equal(i.items.length,0);assert.ok(i.skipped.length);
 const j=inventoryFile('requirements.txt','demo==1.0.0');const r=matchInventory(j,[{id:'TEST-2',affected:[{package:{ecosystem:'PyPI',name:'demo'},ranges:[{type:'ECOSYSTEM',events:[{introduced:'0'}]}]}]}]);assert.equal(r.findings.length,0);assert.ok(r.skipped.length);
});

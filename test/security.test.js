import test from 'node:test';
import assert from 'node:assert/strict';
import {createVault} from '../vault.js';
import {application} from '../server.js';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,rmSync,readFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
const sample={username:'Case_12',email:'demo@example.test',password:'sample-only-12345'};
function setup(t){
  let now=100;
  const v=createVault(':memory:',()=>now);
  t.after(()=>v.close());
  return {v,advance:()=>now+=900000};
}
test('Username validation rejects punctuation and invalid lengths',async t=>{
  const {v}=setup(t);
  for(const username of ['','a'.repeat(33),'ab','a bcd',"O'Neil",'<b>test</b>',null])
    assert.equal(await v.register({...sample,username}),false);
});
test('Email validation and password length are enforced server side',async t=>{
  const {v}=setup(t);
  for(const changes of [{email:'bad'},{email:'<b>@example.org'},{password:'short'},{password:'a'.repeat(129)}])
    assert.equal(await v.register({...sample,...changes}),false);
});
test('Bound values stay data and case-insensitive uniqueness is enforced',async t=>{
  const {v}=setup(t);
  const entry={...sample,password:"O'Neil & Co. passphrase"};
  assert.ok(await v.register(entry));
  assert.ok(await v.login(entry));
  assert.equal(await v.register({...entry,username:'CASE_12',email:'other@example.test'}),false);
  assert.equal(await v.register({...entry,username:'another'}),false);
});
test('Password hashes use independent salts and no plaintext column',async t=>{
  const dir=mkdtempSync(join(tmpdir(),'safevault-')), file=join(dir,'test.db');
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const v=createVault(file);
  await v.register(sample);await v.register({...sample,username:'Case_13',email:'second@example.test'});v.close();
  const db=new DatabaseSync(file);
  const [a,b]=db.prepare('SELECT * FROM Users').all();db.close();
  assert.notEqual(a.Salt,b.Salt);assert.notDeepEqual(a.PasswordHash,b.PasswordHash);
  assert.equal('Password' in a,false);assert.equal(a.PasswordHash.length,64);
});
test('Incorrect login and unknown user fail identically',async t=>{
  const {v}=setup(t);await v.register(sample);
  assert.equal(await v.login({...sample,password:'not-the-right-password'}),null);
  assert.equal(await v.login({...sample,username:'Missing'}),null);
});
test('Client role requests are ignored and promotion invalidates sessions',async t=>{
  const {v}=setup(t);await v.register({...sample,role:'Admin'});
  const id=await v.login(sample);
  assert.equal(v.current(id).Role,'User');assert.equal(v.list(id),null);
  assert.ok(v.promote(sample.username));assert.equal(v.current(id),null);
  const rows=v.list(await v.login(sample));
  assert.deepEqual(Object.keys(rows[0]).sort(),['Role','Username']);
  assert.equal(rows[0].Role,'Admin');
});
test('Expiry and logout revoke access',async t=>{
  const {v,advance}=setup(t);await v.register(sample);
  const first=await v.login(sample),second=await v.login(sample);
  assert.notEqual(first,second);v.logout(first);assert.equal(v.current(first),null);
  assert.ok(v.current(second));advance();assert.equal(v.current(second),null);
});
async function web(t){
  const {v}=setup(t),app=application(v);
  await new Promise(resolve=>app.listen(0,'127.0.0.1',resolve));
  t.after(()=>app.close());
  const origin='http://127.0.0.1:'+app.address().port;
  const post=(route,data,headers={})=>fetch(origin+route,{method:'POST',headers:{origin,'Content-Type':'application/json',...headers},body:JSON.stringify(data)});
  const get=(route,cookie='')=>fetch(origin+route,{headers:{cookie}});
  return {post,get,v};
}
test('HTTP sign-in, session cookie restrictions, admin policy and logout',async t=>{
  const {get,post,v}=await web(t);
  assert.equal((await get('/admin')).status,401);
  assert.equal((await post('/register',sample)).status,201);
  const r=await post('/login',sample);assert.equal(r.status,200);
  const hdr=r.headers.get('set-cookie');assert.match(hdr,/HttpOnly/);assert.match(hdr,/SameSite=Strict/);
  const cookie=hdr.split(';')[0];
  assert.equal((await get('/admin',cookie)).status,403);
  assert.equal((await (await get('/me',cookie)).json()).Username,sample.username);
  await post('/logout',{},{cookie});assert.equal((await get('/me',cookie)).status,401);
  v.promote(sample.username);
  const admin=(await post('/login',sample)).headers.get('set-cookie').split(';')[0];
  assert.equal((await get('/admin',admin)).status,200);
});
test('Origin, content type and request size controls',async t=>{
  const {post}=await web(t);
  assert.equal((await post('/login',sample,{origin:'https://example.test'})).status,403);
  assert.equal((await post('/login',sample,{'Content-Type':'text/plain'})).status,415);
  assert.equal((await post('/login',{name:'a'.repeat(2500)})).status,413);
});
test('UI uses text output, restrictive CSP and non-cacheable responses',async t=>{
  const {get}=await web(t);const page=await get('/');
  assert.match(page.headers.get('content-security-policy'),/default-src 'self'/);
  assert.equal(page.headers.get('cache-control'),'no-store');
  assert.match(await page.text(),/Account access/);
  const source=await (await get('/ui.js')).text();
  assert.match(source,/textContent/);assert.doesNotMatch(source,/innerHTML|document.write/);
});
test('Database lookups bind untrusted values',()=>{
  const source=readFileSync(new URL('../vault.js',import.meta.url),'utf8');
  assert.match(source,/WHERE Username=\?/);assert.match(source,/VALUES\(\?,\?,\?,\?\)/);
  assert.doesNotMatch(source,/\$\{/);
});

import {createServer} from 'node:http';
import {readFileSync} from 'node:fs';
import {pathToFileURL} from 'node:url';
import {createVault} from './vault.js';
const page=readFileSync(new URL('index.html',import.meta.url));
const css=readFileSync(new URL('style.css',import.meta.url));
const js=readFileSync(new URL('ui.js',import.meta.url));
export function application(vault) {
  let busy=0, windowStart=0, attempts=0;
  return createServer(async(req,res)=>{
    const host='127.0.0.1:'+req.socket.localPort;
    const send=(status,data,type='application/json')=>{
      res.writeHead(status,{'Content-Type':type+'; charset=utf-8'});
      res.end(Buffer.isBuffer(data)?data:JSON.stringify(data));
    };
    res.setHeader('Content-Security-Policy',"default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
    res.setHeader('X-Content-Type-Options','nosniff');
    res.setHeader('Cache-Control','no-store');
    res.setHeader('Referrer-Policy','no-referrer');
    if(req.headers.host!==host)return send(403,'Invalid host');
    const sid=req.headers.cookie?.match(/(?:^|; *)sid=([0-9a-f]{64})(?:;|$)/)?.[1];
    try {
      if(req.method==='GET'){
        if(req.url==='/')return send(200,page,'text/html');
        if(req.url==='/ui.js')return send(200,js,'text/javascript');
        if(req.url==='/style.css')return send(200,css,'text/css');
        const user=vault.current(sid);
        if(!user)return send(401,'Sign in first.');
        if(req.url==='/me')return send(200,user);
        if(req.url==='/admin'){
          const rows=vault.list(sid);
          return rows?send(200,rows):send(403,'Admin permission required.');
        }
        return send(404,'Unknown page');
      }
      if(req.method!=='POST')return send(405,'Unsupported method');
      if(req.headers.origin!=='http://'+host)return send(403,'Invalid origin');
      if(req.headers['content-type']!=='application/json')return send(415,'JSON required');
      const cookie=(value,ttl)=>res.setHeader('Set-Cookie','sid='+value+'; Max-Age='+ttl+'; HttpOnly; SameSite=Strict; Path=/');
      if(req.url==='/logout'){vault.logout(sid);cookie('',0);return send(200,'Signed out');}
      if(!['/register','/login'].includes(req.url))return send(404,'Unknown action');
      if(Date.now()-windowStart>60000){windowStart=Date.now();attempts=0;}
      if(++attempts>30||busy>=2)return send(429,'Please retry later.');
      let text='';
      req.setEncoding('utf8');
      for await (const chunk of req){text+=chunk;if(text.length>2048)return send(413,'Request too large');}
      let fields;
      try {fields=JSON.parse(text);}catch{return send(400,'Invalid request');}
      if(!fields||typeof fields!=='object'||Array.isArray(fields))return send(400,'Invalid fields');
      busy++;
      try {
        if(req.url==='/register'){
          const ok=await vault.register(fields);
          return ok?send(201,'Account created. Sign in to continue.'):send(400,'Check the fields or use a different username and email.');
        }
        const id=await vault.login(fields);
        if(!id)return send(401,'Invalid credentials.');
        vault.logout(sid);cookie(id,900);return send(200,'Signed in.');
      } finally {busy--;}
    }catch{if(!res.headersSent)send(500,'Unable to process request.');}
  });
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
  process.umask(0o077);
  application(createVault('safevault.db')).listen(8080,'127.0.0.1',()=>console.log('Open http://127.0.0.1:8080'));
}

// Local-only fixture server for manual UI checks. Never serves user files.
import {createServer} from 'node:http';
import {readFileSync} from 'node:fs';
const token='ab'.repeat(32);
const page=readFileSync(new URL('../src/web/index.html',import.meta.url));
const server=createServer((req,res)=>{
 const url=new URL(req.url,'http://localhost');
 if(url.pathname!=='/' && req.headers.authorization!=='Bearer '+token){res.writeHead(401).end('Unauthorized');return;}
 if(url.pathname==='/'){res.setHeader('Content-Type','text/html');res.end(page);return;}
 if(url.pathname==='/files'){
 res.setHeader('Content-Type','application/json');
 res.end(JSON.stringify([{name:'Trip',dir:true},{name:'Trip/notes.txt',size:42},{name:'Trip/Photo <1>.jpg',size:1234567}]));return;
 }
 if(url.pathname==='/upload' && req.method==='POST'){req.resume();res.writeHead(201).end();return;}
 res.writeHead(404).end();
});
server.listen(0,'127.0.0.1',()=>console.log('http://127.0.0.1:'+server.address().port+'/#'+token));
setTimeout(()=>server.close(),300000).unref();

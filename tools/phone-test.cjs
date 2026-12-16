// Windows + Ubuntu WSL. The live credential is only rendered on a loopback page.
const fs = require('node:fs'), path = require('node:path'), http = require('node:http');
const {randomBytes} = require('node:crypto');
const {spawn} = require('node:child_process');
const {createInterface} = require('node:readline');
const vendor = path.join(path.dirname(process.execPath), 'node_modules/npm/node_modules/qrcode-terminal/vendor/QRCode');
const QR = require(vendor), levels = require(path.join(vendor,'QRErrorCorrectLevel'));
if(process.argv[2] !== '--public-synthetic-test') throw Error('Explicit --public-synthetic-test required');
const folder = path.resolve(__dirname, '../target/phone-test');
fs.mkdirSync(folder, {recursive:true});
const state = {phase:'starting',decoys:0,denied:0};
const save = () => fs.writeFileSync(path.join(folder,'public-status.json'), JSON.stringify(state));
save();
const child = spawn('wsl.exe',['-d','Ubuntu','--exec','python3','tools/phone-test.py',process.argv[2]], {
  cwd:path.dirname(__dirname), windowsHide:true, stdio:['ignore','pipe','inherit']
});
const route = '/'+randomBytes(16).toString('hex');
let svg = '';
const page = http.createServer((req,res)=>{
  res.setHeader('Cache-Control','no-store');
  res.setHeader('Referrer-Policy','no-referrer');
  res.setHeader('Content-Security-Policy',"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'");
  if(req.headers.host !== '127.0.0.1:'+page.address().port || req.method !== 'GET') return res.writeHead(403).end();
  if(req.url === route+'/status') return res.end(JSON.stringify(state));
  if(req.url !== route) return res.writeHead(404).end();
  res.setHeader('Content-Type','text/html; charset=utf-8');
  res.end(`<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1"><title>Warpdrop · Phone test</title>
  <style>body{font:17px/1.55 system-ui;background:#0c2927;color:white;margin:0}main{max-width:850px;margin:7vh auto;padding:22px}section{display:flex;align-items:center;flex-wrap:wrap;gap:32px}article{flex:1;min-width:275px}svg{width:380px;max-width:100%;border-radius:18px}b,small{color:#99edc6}footer{padding:20px;border:1px solid #54837a;border-radius:10px;margin-top:20px}</style>
  <main><small>WARPDROP · ENCRYPTED PHONE TEST</small><h1>Scan with your phone</h1><section>${svg}<article>
  <b>${state.host}</b><p>Download <b>Warpdrop-test.txt</b> in Chrome, then tap the upload box to send that same file back.</p>
  <p>Only use the generated test file. This connection goes through Cloudflare. Stop if you see a certificate warning.</p>
  <p>Expires at ${new Date(state.expires).toLocaleTimeString()}. Keep the QR private.</p></article></section>
  <p id="events"></p><footer id="state">Waiting for the returned file…</footer></main>
  <script>const timer=setInterval(async()=>{try{const s=await(await fetch(location.pathname+'/status')).json();document.getElementById('events').textContent='Decoy requests: '+s.decoys+' · Rejected requests: '+s.denied; if(s.phase==='ready')return;document.getElementById('state').textContent=s.phase==='matched'?'Byte-for-byte match · Downloads / Warpdrop / '+s.filename:'Session ended.'}catch{document.getElementById('state').textContent='Session ended.'}clearInterval(timer);document.querySelector('svg')?.remove()},1000)</script>`);
});
createInterface({input:child.stdout}).on('line',line=>{
  const msg=JSON.parse(line);
  if(msg.phase==='security'){state.decoys=msg.decoys;state.denied=msg.denied;save();return;}
  if(msg.phase==='matched'){
    state.phase='matched';state.filename=msg.filename;svg='';save();return;
  }
  if(msg.phase!=='ready')return;
  const qr=new QR(-1,levels.M);
  qr.addData(msg.link);qr.make();
  const width=qr.getModuleCount()+8;
  let blocks='';
  qr.modules.forEach((row,y)=>row.forEach((v,x)=>{if(v)blocks+='M'+(x+4)+' '+(y+4)+'h1v1h-1z'}));
  svg='<svg role="img" aria-label="Scan to open Warpdrop" viewBox="0 0 '+width+' '+width+'" shape-rendering="crispEdges"><rect width="100%" height="100%" fill="white"/><path d="'+blocks+'"/></svg>';
  page.listen(0,'127.0.0.1',()=>{
    Object.assign(state,{phase:'ready',host:new URL(msg.link).host,expires:Math.floor(msg.expires*1000),page:'http://127.0.0.1:'+page.address().port+route});
    save();console.log(state.page);
  });
});
child.on('exit',code=>{
  if(state.phase!=='matched')state.phase=code?'failed':'expired';
  svg='';save();setTimeout(()=>page.close(),10000);
});

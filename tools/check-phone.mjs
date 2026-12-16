// Execute the real phone page with Node Web Crypto and a minimal DOM.
import {runInNewContext} from 'node:vm';
import {webcrypto} from 'node:crypto';
import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
const {base, keys, sample}=JSON.parse(readFileSync(0,'utf8'));
assert.equal(new URL(base).hostname,'127.0.0.1');
const page=await (await fetch(base)).text();
assert(!page.includes(sample) && !page.includes(keys));
const code=page.match(/<script>([\s\S]*?)<\/script>/)[1];
let download, returned, count=0, signed;
const nodes={status:{},file:{},download:{hidden:true},upload:{hidden:true}};
const context={crypto:webcrypto,TextEncoder,Blob,URL,location:{hash:'#'+keys},
  history:{replaceState(a,b,url){assert.equal(url,'/');context.location.hash=''}},
  document:{getElementById:id=>nodes[id]},
  fetch:async(route,options)=>{
    assert.equal(context.location.hash,'');
    assert(!JSON.stringify(options.headers).includes(keys));
    assert(!route.includes('#'));
    signed=options.headers;
    if(route==='/parcel'){
      const r=await fetch(base+route,options);
      download=Buffer.from(await r.clone().arrayBuffer());
      assert(!download.includes(Buffer.from(sample)));
      return r;
    }
    assert.equal(route,'/return');
    returned=Buffer.from(options.body);
    assert(!returned.includes(Buffer.from(sample)));
    count++;
    const post=body=>fetch(base+route,{...options,body});
    const bad=Buffer.from(returned);bad[bad.length-1]^=1;
    assert.equal((await post(bad)).status,403);
    assert.equal((await post(download)).status,403);
    assert.equal((await post(Buffer.from(sample))).status,403);
    return post(returned);
  }};
await runInNewContext(code,context);
assert.equal(nodes.download.hidden,false);
assert.equal(await (await fetch(nodes.download.href)).text(),sample);
const choose=async bytes=>nodes.file.onchange({target:{files:[new Blob([bytes])]}});
await choose('X'.repeat(sample.length));
assert.equal(count,0);
await choose(sample);
assert.equal(count,1);
assert.match(nodes.status.textContent,/Sent/);
assert.equal((await fetch(base+'/return',{method:'POST',headers:signed,body:returned})).status,403);
console.log('PASS browser encryption, wrong selection, tampering, reflection, plaintext and replay rejection');

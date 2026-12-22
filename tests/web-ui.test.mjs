// Exercise the embedded JS without external browser packages or a live server.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
const html=readFileSync(new URL('../src/web/index.html',import.meta.url),'utf8');
const code=html.match(/<script>([\s\S]+?)<\/script>/)[1];

class Element {
  children=[];
  classList={add(){}, remove(){}};
  setAttribute(name,value){this[name]=value}
  append(...nodes){this.children.push(...nodes)}
  set innerHTML(value){throw Error('Unsafe markup insertion')}
}

const fixture='ab'.repeat(32);
async function render(files,ok=true,uploadStatus=201,hash='#'+fixture){
  const nodes=Object.fromEntries(Array.from(html.matchAll(/id="(\w+)"/g),m=>[m[1],new Element()]));
  const requests=[];
  const forms=[];
  const document={body:{append(form){forms.push(form);form.submit=()=>{};form.remove=()=>{}}},getElementById:id=>nodes[id],createElement:()=>new Element()};
  const fetch=async(url,options)=>{
    requests.push({url,method:options?.method??'GET'});
    assert.equal(options.headers.Authorization,'Bearer '+fixture);
    if(options?.method==='POST'){
      const status=typeof uploadStatus==='function'?await uploadStatus(url,options):uploadStatus;
      return {ok:status===201,status};
    }
    return {ok,json:async()=>files};
  };
  runInNewContext(code,{document,fetch,AbortController,location:{hash},history:{replaceState(a,b,url){assert.equal(url,'/')}}},{timeout:1000});
  await new Promise(resolve=>setImmediate(resolve));
  return {nodes,requests,forms};
}

test('Untrusted names are plain text and folder indexes are preserved',async()=>{
  const name='photos/<img onerror=alert(1)>.jpg';
  const {nodes,forms}=await render([{dir:true},{name,size:42}]);
  assert.equal(nodes.count.textContent,'1 file');
  nodes.zip.onclick();
  const row=nodes.list.children[0];
  assert.equal(row.children[0].textContent,name);
  assert.equal(row.children[1]['aria-label'],'Download '+name);
  row.children[1].onclick();
  assert.deepEqual(forms.map(f=>f.action),['/archive','/file/1']);
  for(const form of forms){
    assert.equal(form.method,'POST');
    assert.equal(form.children[0].name,'token');
    assert.equal(form.children[0].value,fixture);
  }
});
test('Single item hides archive and invalid sessions fail closed',async()=>{
  assert.equal((await render([{name:'notes.txt',size:0}])).nodes.zip.hidden,true);
  const {nodes}=await render([],false);
  assert.equal(nodes.count.textContent,'Session unavailable. Ask the sender for a fresh link.');
  assert.equal(nodes.list.children.length,0);
});
test('Uploads encode names and reject files above the size limit',async()=>{
  const {nodes,requests}=await render([]);
  await nodes.picker.onchange({target:{files:[{name:'one & two.txt',size:40}]}});
  assert.equal(requests[1].url,'/upload?name=one%20%26%20two.txt');
  assert.equal(requests[1].method,'POST');
  await nodes.picker.onchange({target:{files:[{name:'large',size:33554433}]}});
  assert.equal(requests.length,2);
  assert.match(nodes.status.textContent,/32 MiB or less/);
  assert.match(nodes.status.textContent,/Completed 0 of 1/);
});

test('An unavailable session sends no dropped file body',async()=>{
  const {nodes,requests}=await render([],false);
  await nodes.drop.ondrop({preventDefault(){},dataTransfer:{files:[{name:'fixture',size:1}]}});
  assert.deepEqual(requests.map(r=>r.method),['GET']);
});

test('An expired upload stops the queue and disables subsequent submissions',async()=>{
  const {nodes,requests}=await render([],true,401);
  const target={files:[{name:'first',size:1},{name:'second',size:1}]};
  await nodes.picker.onchange({target});
  await nodes.picker.onchange({target});
  assert.equal(nodes.picker.disabled,true);
  assert.match(nodes.status.textContent,/fresh link/);
  assert.deepEqual(requests.map(r=>r.method),['GET','POST']);
});

test('A forbidden upload closes both picker and drop submissions',async()=>{
  const {nodes,requests}=await render([],true,403);
  const files=[{name:'first',size:1},{name:'second',size:1}];
  await nodes.picker.onchange({target:{files}});
  assert.equal(nodes.picker.disabled,true);
  await nodes.drop.ondrop({preventDefault(){},dataTransfer:{files}});
  await nodes.picker.onchange({target:{files}});
  assert.match(nodes.status.textContent,/fresh link/);
  assert.deepEqual(requests.map(r=>r.method),['GET','POST']);
});

test('A busy sender permits a later retry',async()=>{
  const {nodes,requests}=await render([],true,429);
  const target={files:[{name:'file',size:1}]};
  await nodes.picker.onchange({target});
  assert.equal(nodes.picker.disabled,false);
  await nodes.picker.onchange({target});
  assert.deepEqual(requests.map(r=>r.method),['GET','POST','POST']);
});

for(const denial of [401,403]){
  test('A '+denial+' stops an overlapping queue even if a success arrives late',async()=>{
    let release,signal;
    const pending=new Promise(resolve=>{release=resolve});
    const {nodes,requests}=await render([],true,(url,options)=>{
      if(url.endsWith('slow')){
        signal=options.signal;
        return pending;
      }
      return denial;
    });
    const submit=(...names)=>nodes.picker.onchange({target:{files:names.map(name=>({name,size:1}))}});
    const prior=submit('slow','queued');
    await submit('denied');
    release(201);
    await prior;
    assert.deepEqual(requests.map(r=>r.url),['/files','/upload?name=slow','/upload?name=denied']);
    assert.equal(signal.aborted,true);
    assert.equal(nodes.picker.disabled,true);
    assert.match(nodes.status.textContent,/fresh link/);
  });
}

test('Reloads and malformed QR fragments do not spend credential attempts',async()=>{
  for(const hash of ['','#','#short','#'+fixture.slice(1),'#'+fixture+'0','#'+'g'.repeat(64)]){
    const {nodes,requests}=await render([],true,201,hash);
    await nodes.picker.onchange({target:{files:[{name:'sample',size:1}]}});
    assert.deepEqual(requests,[]);
    assert.match(nodes.count.textContent,/fresh link/);
    assert.equal(nodes.picker.disabled,true);
  }
});

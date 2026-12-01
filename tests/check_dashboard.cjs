// Exercise the actual dashboard script in a small DOM stub, not a browser integration test.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
class Element {
  constructor(){this.children=[];this.handlers={};this.textContent='';this.value='';}
  replaceChildren(){this.children=[];}
  append(x){this.children.push(x);}
  addEventListener(name,fn){this.handlers[name]=fn;}
}
const elements=new Map();
const document={getElementById(id){if(!elements.has(id))elements.set(id,new Element());return elements.get(id)},createElement(){return new Element()}};
const $=document.getElementById;
$('filter').value='all';$('stage').value='all';$('days').value='7';$('token').value='example-token';
const example={total:3,buckets:[{day:20000,stage:'chat',decision:'deny',effective:'deny',count:2},{day:20000,stage:'session',decision:'verify',effective:'allow',count:1}],replay:{eligible:2,sampled:2,limit:2000,modes:[{mode:'shadow',decision:{allow:0,verify:0,deny:2},effective:{allow:2,verify:0,deny:0},changed_effective:2}]}};
let hold=false, pending=[];
const fetch=async p=>{if(hold)await new Promise(r=>pending.push(r));return {ok:true,json:async()=>p.includes('analytics')?example:p.includes('reviews')?{reviews:[]}:{mode:'enforce',events:[{ts:1728000000,device:'abc',stage:'chat',country:'RU',asn:1,score:100,decision:'deny',effective:'deny',reasons:['region_restricted']}]}}};
const context=vm.createContext({document,fetch,Date,Map,Object,encodeURIComponent});
const raw=fs.readFileSync(path.join(__dirname,'../deploy/dashboard.html'),'utf8');
vm.runInContext(raw.match(/<script>([\s\S]*?)<\/script>/)[1],context);
(async()=>{
  await $('refresh').handlers.click();
  assert.equal($('total').textContent,3);assert.equal($('verify').textContent,1);assert.equal($('deny').textContent,2);
  assert.equal($('timeline').children.length,1);assert.equal($('stages').children.length,2);assert.equal($('comparison').children.length,1);
  assert.match($('coverage').textContent,/2 из 3/);
  assert.match($('rows').children[0].children[7].textContent,/Регион ограничен/);
  $('stage').value='session';$('stage').handlers.change();assert.equal($('rows').children.length,0);
  assert.equal($('total').textContent,3);
  hold=true;const inflight=$('refresh').handlers.click();$('clear').handlers.click();pending.forEach(r=>r());await inflight;
  assert.equal($('total').textContent,'—');assert.equal($('token').value,'');assert.equal($('comparison').children.length,0);
  console.log('PASS: dashboard totals, stages, explanations, filters, stale responses after token clear');
})().catch(e=>{console.error(e);process.exitCode=1;});

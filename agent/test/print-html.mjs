import { createHash } from 'node:crypto';
const AGENT='wss://localhost:8181', SIGNER='http://127.0.0.1:8099';
const ss=(c,p,t)=>JSON.stringify({call:c,params:p===undefined?null:p,timestamp:t});
async function sig(s){const h=createHash('sha256').update(s,'utf8').digest('hex');
  const r=await fetch(`${SIGNER}/api/v1/print/sign`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({request:h})});return r.json();}
const pend=new Map();let n=0;
const ws=new WebSocket(AGENT);
ws.addEventListener('message',e=>{const m=JSON.parse(e.data);const p=pend.get(m.uid);if(!p)return;pend.delete(m.uid);m.error?p.reject(new Error(m.error)):p.resolve(m.result);});
function send(msg){return new Promise((res,rej)=>{msg.uid='h'+(++n);pend.set(msg.uid,{resolve:res,reject:rej});setTimeout(()=>{if(pend.delete(msg.uid))rej(new Error('timeout'))},120000);ws.send(JSON.stringify(msg));});}
async function call(c,p){const m={call:c,params:p===undefined?null:p,timestamp:Date.now()};const s=await sig(ss(m.call,m.params,m.timestamp));m.signature=s.signature;m.signAlgorithm=s.algorithm;return send(m);}
// The ERP's own shipping-label HTML shape (engines/qz_payload.go shippingLabelHTML).
const html=`<html><head><meta charset="utf-8"><style>
body{font-family:sans-serif;margin:0;padding:8mm}
.pin{font-size:48pt;font-weight:bold}
.carrier{font-size:20pt}.awb{font-size:16pt}
td.k{font-weight:bold;padding-right:6mm}
</style></head><body>
<div class="pin">560001</div><hr>
<div class="carrier">BLUEDART</div>
<div class="awb">AWB 12345678901</div>
<table><tr><td class="k">Order</td><td>SO-2026-00042</td></tr>
<tr><td class="k">Booking</td><td>BK-9911</td></tr>
<tr><td class="k">Customer</td><td>Ravi Kumar — ₹1,250</td></tr></table>
</body></html>`;
ws.addEventListener('open',async()=>{
  const cert=await (await fetch(`${SIGNER}/api/v1/print/certificate`)).json();
  await send({certificate:cert.certificate,timestamp:Date.now()});
  const t0=Date.now();
  try{
    await call('print',{printer:{name:'PrintBridge HTML Test'},options:{copies:1,jobName:'PrintBridge HTML test'},
      data:[{type:'pixel',format:'html',flavor:'plain',data:html}]});
    console.log('HTML PRINT ACCEPTED in',((Date.now()-t0)/1000).toFixed(1),'s');
  }catch(e){console.log('HTML PRINT FAILED:',e.message);process.exit(1);}
  ws.close();process.exit(0);
});

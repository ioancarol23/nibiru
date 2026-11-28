{
const $=s=>document.querySelector(s), $$=s=>[...document.querySelectorAll(s)];
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const enc=new TextEncoder();
const b64u=buf=>btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const hex=buf=>[...new Uint8Array(buf)].map(b=>b.toString(16).padStart(2,'0')).join('');
const unhex=h=>Uint8Array.from(h.match(/../g).map(x=>parseInt(x,16)));
const rnd=n=>crypto.getRandomValues(new Uint8Array(n));
const rid=(p,n=8)=>{const A='ABCDEFGHJKLMNPQRSTUVWXYZ23456789';return p+[...rnd(n)].map(b=>A[b%32]).join('')};
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
const sha=async s=>hex(await crypto.subtle.digest('SHA-256',enc.encode(s)));
const EC={name:'ECDSA',namedCurve:'P-256'},SG={name:'ECDSA',hash:'SHA-256'};
const nf=n=>Math.round(n).toLocaleString('ro-RO');
const tm=s=>s?new Date(s).toLocaleTimeString('ro-RO'):'';

let CFG=null,ME=null,TIX=[],DEV=null,SESS=null;
try{SESS=localStorage.getItem('cheia_sess')}catch(e){}
async function api(path,body){
  const r=await fetch('/api'+path,{method:body?'POST':'GET',headers:{'content-type':'application/json',...(SESS?{authorization:'Bearer '+SESS}:{})},body:body?JSON.stringify(body):undefined});
  const j=await r.json().catch(()=>({error:'Răspuns invalid de la server ('+r.status+')'}));
  if(!r.ok){const e=new Error(j.error||('Eroare '+r.status));e.status=r.status;throw e}
  return j;
}

/* ---------- cheia telefonului (IndexedDB, privată non-exportabilă) ---------- */
let MEMKV={};
const idb=()=>new Promise((res,rej)=>{const r=indexedDB.open('cheia',1);r.onupgradeneeded=()=>r.result.createObjectStore('kv');r.onsuccess=()=>res(r.result);r.onerror=()=>rej(r.error)});
async function kvGet(k){try{const d=await idb();return await new Promise(r=>{const q=d.transaction('kv').objectStore('kv').get(k);q.onsuccess=()=>r(q.result);q.onerror=()=>r(MEMKV[k])})}catch(e){return MEMKV[k]}}
async function kvSet(k,v){MEMKV[k]=v;try{const d=await idb();await new Promise(r=>{const t=d.transaction('kv','readwrite');t.objectStore('kv').put(v,k);t.oncomplete=r;t.onerror=r})}catch(e){}}
async function newDevice(){const kp=await crypto.subtle.generateKey(EC,false,['sign','verify']);const jwk=await crypto.subtle.exportKey('jwk',kp.publicKey);return{priv:kp.privateKey,jwk:{kty:'EC',crv:'P-256',x:jwk.x,y:jwk.y},fp:(await sha(jwk.x+jwk.y)).slice(0,16)}}
const devOk=()=>DEV&&ME&&DEV.fp===ME.fp;

/* ---------- CNP fictiv ---------- */
const CK='279146358279';
const ctrl=c=>{let s=0;for(let i=0;i<12;i++)s+=+c[i]*+CK[i];const r=s%11;return r===10?1:r};
function cnpGen(){
  const r=a=>a[Math.floor(Math.random()*a.length)],p=(n,l=2)=>String(n).padStart(l,'0'),R=n=>Math.floor(Math.random()*n);
  const s=r([1,2,5,6]),yy=s<5?85+R(15):R(9);
  const c=`${s}${p(yy)}${p(1+R(12))}${p(1+R(28))}${p(1+R(40))}${p(1+R(998),3)}`;return c+ctrl(c);
}
const FN=['Ioana','Andrei','Maria','Radu','Elena','Vlad','Ana','Matei','Irina','Tudor','Sara','Luca'],LN=['Marin','Popa','Stan','Dobre','Ene','Tudose','Lazăr','Neagu','Barbu','Toma'];
const fakeName=()=>FN[Math.floor(Math.random()*FN.length)]+' '+LN[Math.floor(Math.random()*LN.length)];

/* ---------- sesiune ---------- */
async function loadMe(){
  DEV=await kvGet('dev');
  if(!SESS){ME=null;TIX=[];return}
  try{const r=await api('/me');ME=r.user;TIX=r.tickets}
  catch(e){if(e.status===401){logout(true)}}
}
function logout(silent){SESS=null;ME=null;TIX=[];try{localStorage.removeItem('cheia_sess')}catch(e){}if(!silent)renderAll()}
function renderWho(){
  const w=$('#who');
  if(!ME){w.innerHTML='<span>Nu ești conectat.</span> <a href="#cont">Fă-ți cont sau intră pe acest telefon</a>';return}
  w.innerHTML=`<span>Conectat: <b>${esc(ME.name)}</b></span><span class="mut">identitate <code>${esc(ME.short)}</code> · cheie telefon <code>${esc(ME.fp)}</code></span>
   ${devOk()?'<span class="pill ok">telefon legat</span>':'<span class="pill bad">alt telefon e legat acum</span>'}<button class="ghost" id="logout" style="margin-left:auto">Ieși</button>`;
  $('#logout').onclick=()=>logout();
}

/* ---------- 1. Cont ---------- */
let mode='signup';
function setMode(m){mode=m;$('#tSign').setAttribute('aria-pressed',m==='signup');$('#tLogin').setAttribute('aria-pressed',m==='login');$('#nameRow').hidden=m==='login';$('#aGo').textContent=m==='signup'?'Creează contul':'Intră și leagă acest telefon';$('#aErr').textContent='';$('#aGen').hidden=m==='login'}
$('#tSign').onclick=()=>setMode('signup');$('#tLogin').onclick=()=>setMode('login');
$('#aGen').onclick=()=>{$('#aName').value=fakeName();$('#aCnp').value=cnpGen();$('#aPin').value='1234'};
$('#fAuth').onsubmit=async e=>{
  e.preventDefault();$('#aErr').textContent='';$('#aGo').disabled=true;
  const cnp=$('#aCnp').value.trim(),pin=$('#aPin').value.trim();
  try{
    const dev=await newDevice();
    const r=await api('/'+mode,{cnp,pin,name:$('#aName').value,devicePub:dev.jwk});
    await kvSet('dev',dev);DEV=dev;SESS=r.session;try{localStorage.setItem('cheia_sess',SESS)}catch(e){}
    $('#aSaved').innerHTML=mode==='signup'?`Cont creat. Ca să intri de pe alt telefon, notează datele fictive: CNP <code>${esc(cnp)}</code>, PIN <code>${esc(pin)}</code>. Serverul nu le mai poate afișa, pentru că a păstrat doar tokenul <code>${esc(r.user.short)}…</code>.`:'Telefon legat. Cheia telefonului anterior e revocată, iar biletele tale au fost re-semnate pe cheia nouă.';
    $('#aCnp').value='';$('#aPin').value='';$('#aName').value='';
    await loadMe();renderAll();
  }catch(err){$('#aErr').textContent=err.message}
  $('#aGo').disabled=false;
};

/* ---------- plată (Stripe test sau simulat) ---------- */
let stripeJs=null;
const loadStripe=()=>stripeJs||(stripeJs=new Promise((res,rej)=>{const s=document.createElement('script');s.src='https://js.stripe.com/v3/';s.onload=()=>res(Stripe(CFG.stripePk));s.onerror=()=>rej(new Error('Stripe.js nu s-a încărcat'));document.head.appendChild(s)}));
function pay({title,desc,clientSecret,escrow}){
  return new Promise(async(resolve,reject)=>{
    const m=$('#payModal');m.hidden=false;$('#payTitle').textContent=title;$('#payDesc').textContent=desc;$('#payErr').textContent='';$('#payEl').innerHTML='';$('#payGo').disabled=false;
    const close=()=>{m.hidden=true};
    $('#payCancel').onclick=()=>{close();reject(new Error('Plată anulată. Rezervarea expiră singură în 15 minute.'))};
    if(CFG.mode==='stripe'&&clientSecret){
      $('#payHint').innerHTML=`Stripe în modul test. Card de test: <code>4242 4242 4242 4242</code>, orice dată viitoare, orice CVC. Card refuzat: <code>4000 0000 0000 0002</code>.${escrow?' Suma va fi doar <b>blocată</b> (escrow) până la transferul biletului.':''}`;
      try{
        const st=await loadStripe(),els=st.elements({clientSecret,locale:'ro',appearance:{theme:matchMedia('(prefers-color-scheme: dark)').matches?'night':'stripe'}});
        els.create('payment').mount('#payEl');
        $('#payGo').onclick=async()=>{$('#payGo').disabled=true;$('#payErr').textContent='';
          const {error,paymentIntent}=await st.confirmPayment({elements:els,redirect:'if_required'});
          if(error){$('#payErr').textContent=error.message;$('#payGo').disabled=false;return}
          close();resolve(paymentIntent.status)};
      }catch(e){$('#payErr').textContent=e.message}
    }else{
      $('#payEl').innerHTML='<div class="stat"><div class="l">Mod plată simulată</div>Cheile Stripe nu sunt configurate pe server, deci plata e simulată. Restul fluxului rulează pe server.</div>';
      $('#payHint').textContent='';
      $('#payGo').onclick=()=>{close();resolve(escrow?'requires_capture':'succeeded')};
    }
  });
}

/* ---------- 2. Cumpără ---------- */
const L=(cls,txt)=>{const l=$('#payLog');if(l.querySelector('.dim:only-child'))l.innerHTML='';l.insertAdjacentHTML('beforeend',`<div class="${cls}">${esc(txt)}</div>`);l.scrollTop=l.scrollHeight};
const pill=t=>({valid:'<span class="pill ok">valid</span>',listed:'<span class="pill n">la revânzare</span>',locked:'<span class="pill n">în escrow</span>',scanned:'<span class="pill n">intrat</span>'})[t.status]||'';
function renderBuy(){
  if(!CFG)return;
  $('#evName').textContent=CFG.event.name;
  const left=Object.fromEntries(CFG.stock.map(s=>[s.tier,s.total-s.taken]));
  $('#tiers').innerHTML=CFG.event.tiers.map(t=>`<div class="tier"><div style="font-weight:700">${esc(t.name)}</div><div class="mut">${esc(t.desc)}</div><div class="price">${nf(t.price)} RON</div><div class="note">${nf(left[t.id]??0)} rămase din ${nf(t.total)}</div><button class="hot" data-buy="${t.id}" style="margin-top:8px;width:100%">Cumpără</button></div>`).join('');
  $$('[data-buy]').forEach(b=>b.onclick=()=>buy(b.dataset.buy));
  $('#myTix').innerHTML=TIX.length?TIX.map(t=>`<div class="tk"><div><h3>${esc(t.tname)}</h3><div class="mono">${esc(t.id)} · v${t.version}</div><div class="note">semnat de platformă: <code>${esc(t.psig.slice(0,18))}…</code>${t.scanned_at?` · intrat ${tm(t.scanned_at)}, ${esc(t.gate)}`:''}</div></div><div>${pill(t)}</div>
    <div class="acts"><a href="#telefon"><button class="ghost" data-show="${esc(t.id)}">Arată QR</button></a>${t.status==='valid'?`<a href="#revanzare"><button class="ghost" data-sell="${esc(t.id)}">Revinde</button></a>`:''}</div></div>`).join('')
   :`<p class="mut">${ME?'Încă nu ai bilete.':'Fă-ți întâi un cont.'}</p>`;
  $$('[data-show]').forEach(b=>b.onclick=()=>{SEL=b.dataset.show});
  $$('[data-sell]').forEach(b=>b.onclick=()=>{SELL=b.dataset.sell});
}
let busy=false,SEL=null,SELL=null;
async function buy(tier){
  $('#bErr').textContent='';if(!ME){location.hash='cont';return}if(busy)return;busy=true;$$('[data-buy]').forEach(b=>b.disabled=true);
  const idem=rid('idem_',14);$('#payLog').innerHTML='';
  try{
    L('',`POST /api/orders {categorie:${tier}}`);L('dim',`Idempotency-Key: ${idem}`);
    let r=await api('/orders',{tier,idem});
    if($('#dropFirst').checked){
      L('bad',`✗ răspunsul s-a pierdut pe drum (simulat). Serverul a creat deja ${r.order}, dar clientul nu știe.`);
      L('dim','reîncerc cu aceeași cheie…');await sleep(700);
      r=await api('/orders',{tier,idem});
      L('ok',`✓ server: cheia există deja, aceeași comandă ${r.order}${CFG.mode==='stripe'?' și același '+r.pi:''}. Stocul a fost rezervat o singură dată.`);
    }else L('ok',`✓ stoc rezervat atomic · comanda ${r.order}`);
    if(CFG.mode==='stripe')L('dim',`Stripe PaymentIntent ${r.pi} creat cu Idempotency-Key pi_${idem}`);
    L('','→ plată…');
    const st=await pay({title:'Plătește biletul',desc:`${CFG.event.name} · ${nf(r.amount)} RON`,clientSecret:r.clientSecret});
    L('ok',`✓ plată: ${st}`);
    const c=await api(`/orders/${r.order}/confirm`,{});
    L('ok',`✓ bilet emis ${c.ticket.id}, semnat ECDSA de platformă și legat de cheia telefonului ${c.ticket.fp}`);
    const c2=await api(`/orders/${r.order}/confirm`,{});
    L('dim',`confirmare repetată → ${c2.replay?'același bilet, nimic nou emis (idempotent)':'?'}`);
    L('dim','registru: EMITERE adăugată în lanțul de hash-uri');
    SEL=c.ticket.id;
  }catch(e){L('bad','✗ '+e.message);$('#bErr').textContent=e.message}
  busy=false;await refreshCfg();await loadMe();renderAll();
}
async function refreshCfg(){try{CFG=await api('/config')}catch(e){}}

/* ---------- 3. Telefon: QR rotativ ---------- */
const win=()=>Math.floor(Date.now()/(CFG?.win||10000));
async function payload(id,ver,priv,w){return`CH1.${id}.${ver}.${w}.${b64u(await crypto.subtle.sign(SG,priv,enc.encode(`${id}|${ver}|${w}`)))}`}
function drawQR(text){
  const c=$('#qr'),x=c.getContext('2d');x.fillStyle='#fff';x.fillRect(0,0,c.width,c.height);
  if(!text||typeof qrcode!=='function')return;
  const q=qrcode(0,'M');q.addData(text);q.make();const n=q.getModuleCount(),s=c.width/(n+4);x.fillStyle='#10222b';
  for(let r=0;r<n;r++)for(let k=0;k<n;k++)if(q.isDark(r,k))x.fillRect(Math.floor((k+2)*s),Math.floor((r+2)*s),Math.ceil(s),Math.ceil(s));
}
function renderPhone(){
  const sel=$('#gTicket'),ok=TIX.filter(t=>t.status!=='scanned');
  sel.innerHTML=TIX.length?TIX.map(t=>`<option value="${esc(t.id)}"${t.id===SEL?' selected':''}>${esc(t.id)} · ${esc(t.tname)} · ${t.status==='scanned'?'intrat':t.status==='valid'?'valid':'la revânzare'}</option>`).join(''):'<option value="">Niciun bilet</option>';
  if(!SEL&&ok[0]){SEL=ok[0].id;sel.value=SEL}else SEL=sel.value||null;
  lastKey=null;tickQR();
}
$('#gTicket').onchange=()=>{SEL=$('#gTicket').value;lastKey=null;tickQR()};
let lastKey=null,CUR=null;
async function tickQR(){
  $('#qrBar').style.width=((Date.now()%(CFG?.win||10000))/(CFG?.win||10000)*100)+'%';
  const t=TIX.find(x=>x.id===SEL);
  if(!ME||!t){$('#qrName').textContent=ME?'Fără bilet':'Nu ești conectat';$('#qrMeta').textContent='—';drawQR('');CUR=null;$('#qrText').value='';return}
  if(!devOk()){$('#qrName').textContent='Telefonul nu e legat';$('#qrMeta').textContent='Intră din nou cu CNP + PIN pe acest telefon';drawQR('');CUR=null;$('#qrText').value='';return}
  const w=win(),k=t.id+t.version+w;if(k===lastKey)return;lastKey=k;
  CUR=await payload(t.id,t.version,DEV.priv,w);
  $('#qrText').value=CUR;$('#qrName').textContent=ME.name;$('#qrMeta').textContent=`${t.id} · v${t.version} · ${t.status==='scanned'?'deja intrat':'fereastra '+(w%10000)}`;drawQR(CUR);
}
setInterval(()=>{if(location.hash==='#telefon')tickQR()},250);

/* ---------- 4. Revânzare ---------- */
async function renderResale(){
  const valid=TIX.filter(t=>t.status==='valid');
  $('#sellBox').innerHTML=!ME?'<p class="mut">Fă-ți un cont și cumpără un bilet.</p>':valid.length?`
   <label for="rT">Biletul tău</label><select id="rT">${valid.map(t=>`<option value="${esc(t.id)}"${t.id===SELL?' selected':''}>${esc(t.id)} · ${esc(t.tname)} · ${nf(t.face)} RON</option>`).join('')}</select>
   <label for="rP">Preț (maxim <span id="rMax"></span> RON)</label><input id="rP" type="number" inputmode="numeric">
   <div class="err" id="rErr"></div><button class="hot" id="rList">Listează la revânzare</button>`:'<p class="mut">Nu ai bilete valide de listat.</p>';
  const rT=$('#rT');
  if(rT){const upd=()=>{const t=TIX.find(x=>x.id===rT.value),mx=Math.floor(t.face*CFG.cap);$('#rMax').textContent=nf(mx);$('#rP').value=t.face};rT.onchange=upd;upd();
    $('#rList').onclick=async()=>{try{await api(`/tickets/${rT.value}/list`,{price:+$('#rP').value});await loadMe();renderAll()}catch(e){$('#rErr').textContent=e.message}}}
  let ls=[];try{ls=await api('/listings')}catch(e){}
  $('#listings').innerHTML=ls.length?ls.map(t=>{const mine=ME&&t.seller===ME.short;return`<div class="tk" style="margin-bottom:12px"><div><h3>${esc(t.tname)} · ${nf(t.price)} RON</h3><div class="mono">${esc(t.id)} · v${t.version}</div><div class="note">vânzător ${esc(t.sname)} <code>${esc(t.seller)}</code></div></div><div>${t.status==='locked'?'<span class="pill n">rezervat, în escrow</span>':'<span class="pill ok">disponibil</span>'}</div>
    <div class="acts" style="display:block">${mine?`<button class="ghost" data-un="${esc(t.id)}">Retrage</button>`:t.status==='listed'?`<label for="bc${esc(t.id)}">Confirmă-ți CNP-ul (identitatea cumpărătorului)</label><input id="bc${esc(t.id)}" inputmode="numeric" maxlength="13" autocomplete="off">
    <div class="err" id="be${esc(t.id)}"></div><button class="hot" data-rb="${esc(t.id)}">Cumpără cu escrow</button>`:''}<div class="log" id="bl${esc(t.id)}" style="min-height:0;margin-top:10px;display:none"></div></div></div>`}).join('')
   :'<p class="mut">Niciun bilet la revânzare acum.</p>';
  $$('[data-un]').forEach(b=>b.onclick=async()=>{try{await api(`/tickets/${b.dataset.un}/unlist`,{});await loadMe();renderAll()}catch(e){alertIn(b,e.message)}});
  $$('[data-rb]').forEach(b=>b.onclick=()=>resaleBuy(b.dataset.rb));
}
const alertIn=(el,msg)=>el.insertAdjacentHTML('afterend',`<div class="err">${esc(msg)}</div>`);
async function resaleBuy(id){
  const e=$('#be'+id),lg=$('#bl'+id);e.textContent='';
  if(!ME){location.hash='cont';return}
  const w=(c,s)=>{lg.style.display='block';lg.insertAdjacentHTML('beforeend',`<div class="${c}">${esc(s)}</div>`)};
  try{
    const r=await api(`/tickets/${id}/buy`,{cnp:$('#bc'+id).value.trim(),idem:rid('idem_',14)});
    w('ok',`✓ CNP confirmat pentru ${ME.short}. Biletul e rezervat pentru tine 15 min.`);
    const st=await pay({title:'Cumpără biletul revândut',desc:`${id} · ${nf(r.amount)} RON · banii sunt blocați până la transfer`,clientSecret:r.clientSecret,escrow:true});
    w('ok',`✓ plată autorizată (${st}): banii sunt în escrow`);
    const c=await api(`/resale/${r.order}/complete`,{});
    w('ok',`✓ biletul a trecut pe numele tău: v${c.ticket.version}, semnat pe cheia ${c.ticket.fp}`);
    w('ok','✓ codul vânzătorului e revocat');
    w(c.captured?'ok':'bad',c.captured?'✓ escrow încasat, banii merg la vânzător':'✗ încasarea nu a reușit, se reîncearcă');
    SEL=id;await sleep(1200);await loadMe();renderAll();
  }catch(err){const m=err.message;await renderResale();const e2=$('#be'+id);if(e2)e2.textContent=m;else $('#listings').insertAdjacentHTML('afterbegin',`<p class="err">${esc(m)}</p>`)}
}
$('#hGo').onclick=async()=>{const id=$('#hId').value.trim();if(!id)return;try{const h=await api(`/tickets/${encodeURIComponent(id)}/history`);
  $('#custody').innerHTML=h.length?`<ol style="padding-left:20px;margin:0">${h.map((x,i)=>`<li>v${x.v} · ${esc(x.name)} <code>${esc(x.short)}</code> · ${x.price?nf(x.price)+' RON':'emitere'} · ${tm(x.at)} ${i===h.length-1?'<span class="pill ok">actual</span>':'<span class="pill bad">cod revocat</span>'}</li>`).join('')}</ol>`:'Bilet inexistent.'}catch(e){$('#custody').textContent=e.message}};

/* ---------- 5. Poarta: camera + verificare pe server ---------- */
let stream=null,raf=null,lastScan={d:'',t:0},cv=document.createElement('canvas'),cx=cv.getContext('2d',{willReadFrequently:true});
$('#camGo').onclick=async()=>{
  try{
    stream=await navigator.mediaDevices.getUserMedia({video:{facingMode:'environment',width:{ideal:1280}},audio:false});
    const v=$('#vid');v.srcObject=stream;await v.play();$('#camHint').hidden=true;loop();
  }catch(e){$('#camHint').hidden=false;$('#camHint').textContent='Camera nu poate fi pornită: '+e.message}
};
$('#camStop').onclick=stopCam;
function stopCam(){cancelAnimationFrame(raf);if(stream)stream.getTracks().forEach(t=>t.stop());stream=null;$('#camHint').hidden=false;$('#camHint').textContent='Camera e oprită'}
function loop(){
  const v=$('#vid');
  if(v.readyState>=2&&typeof jsQR==='function'){
    const W=Math.min(640,v.videoWidth),H=Math.round(v.videoHeight*W/v.videoWidth);cv.width=W;cv.height=H;cx.drawImage(v,0,0,W,H);
    const code=jsQR(cx.getImageData(0,0,W,H).data,W,H,{inversionAttempts:'dontInvert'});
    if(code&&code.data&&(code.data!==lastScan.d||Date.now()-lastScan.t>4000)){lastScan={d:code.data,t:Date.now()};scan(code.data)}
  }
  raf=requestAnimationFrame(loop);
}
const STEPS=['Format valid','Biletul există în registru','Semnătura platformei pe bilet','Versiunea curentă a biletului','Nu e listat la revânzare','Semnat de telefonul proprietarului actual','Cod proaspăt (se rotește la 10 s)','Nu a mai intrat'];
async function scan(p){
  const t0=performance.now();
  try{
    const r=await api('/gate/scan',{payload:p,gate:$('#gate').value});
    $('#gOut').innerHTML=(r.ok?`<div class="verdict ok"><b>✓ Acces permis</b>Verifică actul: <strong>${esc(r.name)}</strong></div>`:`<div class="verdict bad"><b>✗ Respins</b>${esc(r.reason)}</div>`)+
      `<ul class="steps">${STEPS.map(n=>{const s=r.steps.find(x=>x.n===n);return`<li><span class="ic ${s?(s.good?'y':'x'):'s'}">${s?(s.good?'✓':'✗'):'·'}</span>${n}</li>`}).join('')}</ul>
      <p class="note">Verificat pe server în ${r.ms} ms · dus-întors ${Math.round(performance.now()-t0)} ms · cod <code>${esc(p.slice(0,28))}…</code></p>`;
    if(navigator.vibrate)navigator.vibrate(r.ok?80:[60,60,60]);
  }catch(e){$('#gOut').innerHTML=`<p class="err">${esc(e.message)}</p>`}
}
$('#manGo').onclick=()=>{const v=$('#manual').value.trim();if(v)scan(v)};
$$('[data-atk]').forEach(b=>b.onclick=async()=>{
  const k=b.dataset.atk;
  if(k==='ghost'){const f=await crypto.subtle.generateKey(EC,false,['sign','verify']);return scan(await payload(rid('LF27-'),1,f.privateKey,win()))}
  const t=TIX.find(x=>x.id===SEL)||TIX[0];
  if(!t||!devOk()){$('#gOut').innerHTML='<p class="mut">Ai nevoie de un bilet pe acest telefon: cumpără unul în pasul 2.</p>';return}
  if(k==='ok')return scan(await payload(t.id,t.version,DEV.priv,win()));
  if(k==='shot')return scan(await payload(t.id,t.version,DEV.priv,win()-6));
  if(k==='copy'){const f=await crypto.subtle.generateKey(EC,false,['sign','verify']);return scan(await payload(t.id,t.version,f.privateKey,win()))}
});

/* ---------- 6. Registru + ancore ---------- */
let LEDGER=[],ANCH=[];
async function merkle(h){if(!h.length)return'0'.repeat(64);while(h.length>1){const n=[];for(let i=0;i<h.length;i+=2)n.push(await sha(h[i]+(h[i+1]??h[i])));h=n}return h[0]}
async function loadLedger(){
  try{[LEDGER,ANCH]=await Promise.all([api('/ledger'),api('/anchors')])}catch(e){$('#lRes').innerHTML=`<span class="err">${esc(e.message)}</span>`;return}
  renderLedger();renderAnchors();await audit();
}
function renderLedger(){
  $('#ledger').innerHTML=LEDGER.length?LEDGER.slice(-300).reverse().map(e=>{const o=JSON.parse(e.body);return`<tr><td>${o.i}</td><td>${tm(o.t)}</td><td><b>${esc(o.type)}</b></td><td class="mono">${esc(o.ticket||'')}</td><td class="mono">${esc(Object.entries(o.data||{}).map(([k,v])=>k+': '+v).join(' · '))}</td><td class="mono">${esc(e.hash.slice(0,12))}…</td></tr>`}).join(''):'<tr><td colspan="6" class="mut">Registru gol.</td></tr>';
}
async function audit(){
  let prev='0'.repeat(64),bad=-1;const local=[];
  for(const e of LEDGER){const h=await sha(e.body),o=JSON.parse(e.body);local.push(h);if(bad<0&&(h!==e.hash||o.prev!==prev))bad=o.i;prev=e.hash}
  const res=[];for(const a of ANCH)res.push({a,ok:await merkle(local.slice(0,a.n))===a.root});
  const badA=res.filter(x=>!x.ok);
  $('#lRes').innerHTML=(bad<0?`<span class="pill ok">✓ lanț intact · ${LEDGER.length} intrări</span>`:`<span class="pill bad">✗ lanț rupt la #${bad}</span>`)+' '+
    (!ANCH.length?'<span class="mut">nicio ancoră încă</span>':badA.length?`<span class="pill bad">✗ nu corespunde ancorei #${badA[0].a.i}: istoria a fost rescrisă</span>`:`<span class="pill ok">✓ corespunde ${ANCH.length===1?'ancorei':'tuturor celor '+ANCH.length+' ancore'}</span>`);
}
$('#lLoad').onclick=loadLedger;
$('#lRewrite').onclick=async()=>{
  const k=LEDGER.findIndex(e=>/"type":"(EMITERE|TRANSFER)"/.test(e.body));
  if(k<0){$('#lRes').innerHTML='<span class="mut">Cumpără întâi un bilet.</span>';return}
  let prev=k?LEDGER[k-1].hash:'0'.repeat(64);
  for(let i=k;i<LEDGER.length;i++){const o=JSON.parse(LEDGER[i].body);if(i===k)o.data.catre='id_hacker0000';o.prev=prev;LEDGER[i]={...LEDGER[i],body:JSON.stringify(o)};LEDGER[i].hash=await sha(LEDGER[i].body);prev=LEDGER[i].hash}
  renderLedger();await audit();
  $('#lRes').insertAdjacentHTML('beforeend',`<div class="note" style="margin-top:6px">Intrarea #${k} a fost rescrisă în copia ta locală și toate hash-urile au fost recalculate. Lanțul pare intact, dar ancora îl prinde${ANCH.length?'':' (doar după prima ancorare)'}. Apasă „Descarcă și verifică” ca să revii la registrul real.</div>`);
};
const MAGIC=[0x00,0x4f,0x70,0x65,0x6e,0x54,0x69,0x6d,0x65,0x73,0x74,0x61,0x6d,0x70,0x73,0x00,0x00,0x50,0x72,0x6f,0x6f,0x66,0x00,0xbf,0x89,0xe2,0xe8,0x84,0xe8,0x92,0x94];
const dl=(blob,name)=>{const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=name;document.body.appendChild(a);a.click();a.remove()};
function renderAnchors(){
  $('#anchors').innerHTML=ANCH.length?ANCH.slice().reverse().map(a=>`<tr><td>#${a.i}</td><td>${tm(a.t)}</td><td>0 – ${a.n-1}</td><td class="mono">${esc(a.root.slice(0,16))}…</td><td>${a.ots?`<button class="ghost" data-root="${a.i}">rădăcina.txt</button> <button class="ghost" data-ots="${a.i}">dovada .ots</button> <span class="note">${esc((a.calendar||'').replace('https://',''))}</span>`:'<span class="note">calendarul OpenTimestamps nu a răspuns</span>'}</td></tr>`).join(''):'<tr><td colspan="5" class="mut">Nicio ancoră încă.</td></tr>';
  $$('[data-root]').forEach(b=>b.onclick=()=>{const a=ANCH.find(x=>x.i==b.dataset.root);dl(new Blob([a.root],{type:'text/plain'}),`cheia-ancora-${a.i}.txt`)});
  $$('[data-ots]').forEach(b=>b.onclick=()=>{const a=ANCH.find(x=>x.i==b.dataset.ots);dl(new Blob([new Uint8Array([...MAGIC,0x01,0x08,...unhex(a.digest),...unhex(a.ots)])]),`cheia-ancora-${a.i}.txt.ots`)});
}
$('#aNow').onclick=async()=>{$('#aRes').textContent='…';try{const r=await api('/anchor',{});$('#aRes').innerHTML=r.skipped?'<span class="mut">Nimic nou de ancorat.</span>':`<span class="pill ok">✓ ancora #${r.anchor.i}</span> <span class="mut">${r.anchor.ots?'trimisă la '+esc(r.anchor.calendar):'calendarul nu a răspuns, se reîncearcă la cron'}</span>`;await loadLedger()}catch(e){$('#aRes').innerHTML=`<span class="err">${esc(e.message)}</span>`}};

/* ---------- 6. Simulation ---------- */
function simulate(o){
  const T=600,dwell=40,o0=90,brk=5,q=[],pend={},R={q:[],s:[],org:[],edge:[]};
  const B=o.H*o.bot/(100-o.bot||1)*(o.bot>0?1:0);   // bot sessions so that bot% = share of traffic sessions
  const leaked=B*0.1*0.02;                          // pass edge (10%) AND hold a verified identity (2%)
  for(let c=0;c<50;c++){q.push([0,o.H*0.4/50,'h']);if(leaked)q.push([0,leaked/50,'b'])}   // lottery: bots land at random positions too
  let sold=0,res=0,waitSum=0,adm=0,retries=0,recovered=0,timeouts=0,released=0,soldT=null,maxQ=0,botTix=0,waitlisted=0,charges=0,abandoned=0,soldOut=false;
  const add=(t,x)=>{(pend[t]=pend[t]||[]).push(x)};
  for(let t=0;t<T;t++){
    let admNow=0;const ah=0.6*o.H*(Math.exp(-t/90)-Math.exp(-(t+1)/90));if(!soldOut)q.push([t,ah,'h']);else waitlisted+=ah;
    let avail=o.stock-sold-res,cap=Math.min(o.rate,Math.max(0,avail)/1.8),payN=0;
    while(cap>0.01&&q.length){const e=q[0],k=e[2]==='b'?4:1.8,n=Math.min(e[1],cap,Math.max(0,o.stock-sold-res)/k);if(n<=0.01)break;
      e[1]-=n;cap-=n;res+=n*k;adm+=n;admNow+=n;waitSum+=(t-e[0])*n;add(t+dwell,{n,k,a:0,b:e[2]==='b'});if(e[1]<=0.01)q.shift()}
    const pf=o.out&&t>=o0&&t<o0+brk?1:o.fail/100;
    for(const x of pend[t]||[]){payN+=x.n;const ok=x.n*(1-pf),bad=x.n-ok;sold+=ok*x.k;res-=ok*x.k;charges+=ok;if(x.a>0)recovered+=ok;if(x.b)botTix+=ok*x.k;
      timeouts+=bad*0.3;if(bad>0.01){if(x.a<3){retries+=bad;add(t+2**(x.a+1),{...x,n:bad,a:x.a+1})}else{res-=bad*x.k;released+=bad}}}
    delete pend[t];
    for(const e of q){const d=e[1]*0.0008;e[1]-=d;abandoned+=d}
    if(soldT===null&&sold>=o.stock-1)soldT=t;
    if(!soldOut&&o.stock-sold-res<1&&Object.keys(pend).length===0){soldOut=true}
    if(soldT!==null&&!soldOut)soldOut=true;
    if(soldOut&&q.length){for(const e of q)waitlisted+=e[1];q.length=0}
    const ql=q.reduce((a,e)=>a+e[1],0);maxQ=Math.max(maxQ,ql);
    let act=0;for(const k in pend)for(const x of pend[k])act+=x.n;
    R.q.push(ql);R.s.push(sold>=o.stock-1?o.stock:sold);R.org.push(act*0.25+payN*3+admNow*2+40);
    R.edge.push(ql/5+B*(t<60?15:3)*(soldOut?0.2:1)+ah*4);
  }
  return{...R,B,leaked,blocked:B-leaked,sold:sold>=o.stock-1?o.stock:sold,soldT,maxQ,avgWait:adm?waitSum/adm:0,retries,recovered,dupNoIdem:timeouts,charges,botTix,waitlisted,released,oversell:Math.max(0,sold-o.stock),edgePeak:Math.max(...R.edge),orgPeak:Math.max(...R.org)};
}
const mmss=s=>`${String(Math.floor(s/60)).padStart(2,'0')}:${String(Math.floor(s%60)).padStart(2,'0')}`;
const ctl={H:'#cH',bot:'#cB',fail:'#cF',stock:'#cS',rate:'#cR'};
const fmtO={H:nf,bot:v=>v+'%',fail:v=>v+'%',stock:nf,rate:v=>nf(v)+'/s'},outs={H:'#oH',bot:'#oB',fail:'#oF',stock:'#oS',rate:'#oR'};
for(const k in ctl){const i=$(ctl[k]),u=()=>$(outs[k]).textContent=fmtO[k](+i.value);i.oninput=u;u()}
let SIM=null,cursor=599,hover=null,anim=null;
const kfmt=v=>v>=1e6?(v/1e6).toFixed(1).replace('.',',')+' mil.':v>=1e3?Math.round(v/1e3)+'k':Math.round(v)+'';
function chart(el,data,color,label){
  let svg=el.querySelector('svg');if(!svg){el.innerHTML='';svg=document.createElementNS('http://www.w3.org/2000/svg','svg');el.appendChild(svg)}
  const W=el.clientWidth,H=el.clientHeight,pl=W<520?36:48,pr=10,pt=10,pb=22,iw=W-pl-pr,ih=H-pt-pb;if(iw<=0)return;
  const mx=Math.max(1,...data)*1.08,X=i=>pl+i/599*iw,Y=v=>pt+ih-v/mx*ih;
  const ticks=[0,0.5,1].map(f=>mx/1.08*f);
  let s=ticks.map(v=>`<line x1="${pl}" x2="${W-pr}" y1="${Y(v)}" y2="${Y(v)}" stroke="var(--line)"/><text x="${pl-6}" y="${Y(v)+4}" text-anchor="end" font-size="11" fill="var(--mut)">${kfmt(v)}</text>`).join('');
  s+=[0,2,4,6,8,10].map(m=>`<text x="${X(Math.min(599,m*60))}" y="${H-5}" text-anchor="middle" font-size="11" fill="var(--mut)">${m}′</text>`).join('');
  const n=Math.min(cursor,599);let d='';for(let i=0;i<=n;i+=2)d+=(i?'L':'M')+X(i).toFixed(1)+','+Y(data[i]).toFixed(1);
  if(d)s+=`<path d="${d}L${X(n)},${Y(0)}L${pl},${Y(0)}Z" fill="${color}" opacity=".12"/><path d="${d}" fill="none" stroke="${color}" stroke-width="2" stroke-linejoin="round"/>`;
  if(o_out()&&SIM)s+=`<rect x="${X(90)}" y="${pt}" width="${X(180)-X(90)}" height="${ih}" fill="var(--coral)" opacity=".08"/>`;
  if(hover!==null&&hover<=n)s+=`<line x1="${X(hover)}" x2="${X(hover)}" y1="${pt}" y2="${pt+ih}" stroke="var(--ink)" stroke-dasharray="3 3"/><circle cx="${X(hover)}" cy="${Y(data[hover])}" r="4" fill="${color}" stroke="var(--card)" stroke-width="2"/>`;
  svg.innerHTML=s;svg.onmousemove=e=>{const r=svg.getBoundingClientRect();hover=Math.max(0,Math.min(599,Math.round((e.clientX-r.left-pl)/iw*599)));drawAll()};
  svg.onmouseleave=()=>{hover=null;drawAll()};
}
const o_out=()=>SIM&&SIM.o.out;
function drawAll(){
  if(!SIM){['#fq','#fs','#fo'].forEach(f=>{const el=$(f);el.innerHTML='<p class="mut" style="padding:50px 10px;text-align:center">Pornește on-sale-ul.</p>'});return}
  const i=hover!==null&&hover<=cursor?hover:Math.min(cursor,599);
  chart($('#fq'),SIM.q,'var(--sea)');chart($('#fs'),SIM.s,'var(--coralInk)');chart($('#fo'),SIM.org,'var(--sea)');
  $('#hq').textContent=`${mmss(i)} · ${nf(SIM.q[i])}`;$('#hs').textContent=`${mmss(i)} · ${nf(SIM.s[i])}`;$('#ho').textContent=`${mmss(i)} · ${nf(SIM.org[i])}/s (edge: ${kfmt(SIM.edge[i])}/s)`;
}
function simStats(){
  const r=SIM,done=cursor>=599;
  const st=[[nf(r.s[Math.min(cursor,599)]),`bilete vândute din ${nf(r.o.stock)}`],[done?(r.soldT!==null?mmss(r.soldT):'nu'):'…','sold out la'],[nf(r.maxQ),'coadă maximă'],[done?mmss(r.avgWait):'…','așteptare medie până la checkout'],
   [nf(r.blocked),'sesiuni de boți oprite'],[done?nf(r.botTix):'…','bilete ajunse la boți'],[done?nf(r.retries):'…','plăți reîncercate'],[done?nf(r.recovered):'…','plăți salvate de reîncercare'],
   ['0','debitări duble (idempotență)'],[done?'~'+nf(r.dupNoIdem):'…','debitări duble fără idempotență'],['0','bilete vândute peste stoc'],[kfmt(r.edgePeak)+'/s','vârf de cereri absorbit la edge'],[kfmt(r.orgPeak)+'/s','vârf de cereri la servere'],[done?nf(r.waitlisted):'…','trecuți pe lista de așteptare (revânzare)']];
  $('#simStats').innerHTML=st.map(([v,l])=>`<div class="stat"><div class="v">${v}</div><div class="l">${l}</div></div>`).join('');
}
$('#simRun').onclick=()=>{
  const o={};for(const k in ctl)o[k]=+$(ctl[k]).value;o.out=$('#cO').checked;
  SIM=simulate(o);SIM.o=o;cursor=0;hover=null;cancelAnimationFrame(anim);const t0=performance.now(),dur=matchMedia('(prefers-reduced-motion: reduce)').matches?1:14000;
  const step=now=>{cursor=Math.min(599,Math.floor((now-t0)/dur*599));$('#simClock').textContent=`${mmss(cursor+1)} / 10:00`;drawAll();simStats();if(cursor<599)anim=requestAnimationFrame(step)};anim=requestAnimationFrame(step);
};
const ro=new ResizeObserver(()=>drawAll());['#fq','#fs','#fo'].forEach(f=>ro.observe($(f)));



/* ---------- router ---------- */
function renderAll(){renderWho();renderBuy();renderPhone();if(location.hash==='#revanzare')renderResale()}
async function route(){
  const v=(location.hash||'#cont').slice(1),ok=$$('section[data-v]').some(s=>s.dataset.v===v)?v:'cont';
  $$('section[data-v]').forEach(s=>s.hidden=s.dataset.v!==ok);
  $$('#tabs a').forEach(a=>{if(a.getAttribute('href')==='#'+ok)a.setAttribute('aria-current','page');else a.removeAttribute('aria-current')});
  $('#who').style.display=['onsale','arhitectura','registru'].includes(ok)?'none':'';
  if(ok!=='poarta'&&stream)stopCam();
  if(['bilete','telefon','revanzare'].includes(ok)){await loadMe();renderAll()}
  if(ok==='revanzare')renderResale();if(ok==='registru')loadLedger();if(ok==='onsale')drawAll();
}
window.addEventListener('hashchange',route);
setInterval(()=>{if(location.hash==='#revanzare'&&document.visibilityState==='visible'&&$('#payModal').hidden&&!document.activeElement?.matches('input'))renderResale()},8000);
(async()=>{
  try{CFG=await api('/config');
    $('#banner').innerHTML=CFG.mode==='stripe'?'Plăți: <b>Stripe în modul test</b>. Card de test 4242 4242 4242 4242. Nu se mișcă bani reali.':'Plăți: <b>simulate</b> (cheile Stripe nu sunt configurate). Serverul, baza de date, semnăturile și camera sunt reale.';
    $('#realStripe').textContent=CFG.mode==='stripe'?', plățile Stripe în modul test':'';
  }catch(e){$('#banner').textContent='Serverul nu răspunde: '+e.message}
  await loadMe();renderAll();route();
})();
}

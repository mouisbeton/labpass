"use strict";
const el = id => document.getElementById(id);
const fmt = (v, digits = 2) => v.toLocaleString("id-ID", {maximumFractionDigits: digits});
const bytes = n => n >= 1048576 ? fmt(n / 1048576) + " MiB" : n >= 1024 ? fmt(n / 1024) + " KiB" : n + " B";
const names = {"aes-gcm":"AES-GCM","des-cbc":"DES-CBC","rc4":"RC4","aes-cbc":"AES-CBC (kontrol)"};
function table(target, headers, rows) {
  const t = document.createElement("table");
  const head = t.createTHead().insertRow();
  for (const text of headers) { const cell = document.createElement("th"); cell.textContent = text; head.append(cell); }
  const body = t.createTBody();
  for (const row of rows) {
    const tr = body.insertRow();
    for (const value of row) tr.insertCell().textContent = value;
  }
  target.classList.add("scroll");
  target.replaceChildren(t);
}
function bars(target, series) {
  const max = Math.max(1, ...series.map(x => x[1]));
  target.replaceChildren();
  for (const [label, value] of series) {
    const row = document.createElement("div");
    row.className = "metric-bar";
    const title = document.createElement("span");
    title.textContent = label;
    const track = document.createElement("div");
    track.className = "track";
    const bar = document.createElement("div");
    bar.className = "fill";
    bar.style.width = 100 * value / max + "%";
    track.append(bar);
    const number = document.createElement("output");
    number.textContent = fmt(value);
    row.append(title, track, number);
    target.append(row);
  }
}
function activity(a) {
  el("file-count").textContent = a.Files;
  const legacyOnly = a.Files > 0 && a.Measured === 0;
  el("original-size").textContent = legacyOnly ? "Belum tersedia" : bytes(a.OriginalBytes);
  el("encrypted-size").textContent = legacyOnly ? "Belum tersedia" : bytes(a.EncryptedBytes);
  el("coverage").textContent = a.Files > a.Measured ? "Ukuran dan waktu terukur untuk " + a.Measured + " dari " + a.Files + " berkas. Metrik historis lainnya belum tersedia." : "";
  const sources = {upload:"Unggahan",photo:"Foto",video:"Video",signed:"PDF bertanda tangan",unknown:"Belum tersedia"};
  bars(el("sources"), Object.entries(a.Sources).map(([s,n]) => [sources[s],n]));
  if (a.Ciphers?.length) table(el("activity-table"), ["Algoritma","Salinan","Ukuran total","Rata-rata per berkas"], a.Ciphers.map(c => [names[c.Name],c.Copies,bytes(c.Bytes),fmt(c.MeanMS,3) + " ms"]));
  else el("activity-table").textContent = "Pengukuran belum tersedia.";
}
const colors = {"aes-gcm":"#246acc","des-cbc":"#ca521c",rc4:"#008963","aes-cbc":"#997000"};
const seriesLabels = {"aes-gcm":"AES-256-GCM","des-cbc":"DES-CBC + HMAC",rc4:"RC4-drop3072 + HMAC","aes-cbc":"AES-256-CBC + HMAC (kontrol)"};
function svgNode(parent, tag, attrs, text) {
  const node = document.createElementNS("http://www.w3.org/2000/svg",tag);
  for (const [key,value] of Object.entries(attrs)) node.setAttribute(key,value);
  if (text !== undefined) node.textContent = text;
  parent.append(node);
  return node;
}
function scatter(points){
 const svg=svgNode(el("chart"),"svg",{viewBox:"0 0 720 300",role:"img","aria-label":"Kecepatan enkripsi per berkas"});
 const measured=points.filter(p=>p.NS>0);
 const rate=p=>p.Original*1e9/1048576/p.NS;
 const maxX=Math.max(1,...measured.map(p=>p.Original));
 const maxY=Math.max(1,...measured.map(rate));
 for(let i=0;i<=4;i++){
  const y=235-i*48,x=85+i*145;
  svgNode(svg,"line",{x1:85,x2:665,y1:y,y2:y,stroke:"#ddd"});
  svgNode(svg,"text",{x:77,y:y+4,"text-anchor":"end"},fmt(maxY*i/4));
  svgNode(svg,"text",{x,y:258,"text-anchor":"middle"},bytes(Math.round(maxX*i/4)));
 }
 svgNode(svg,"text",{x:10,y:25},"MiB/s");svgNode(svg,"text",{x:315,y:288},"Ukuran berkas");
 for(const [cipher,color] of Object.entries(colors)){
  if(cipher==="aes-cbc")continue;
  const label=document.createElement("span");label.textContent=names[cipher];label.style.borderColor=color;el("legend").append(label);
 }
 for(const p of measured){
  const dot=svgNode(svg,"circle",{cx:85+580*p.Original/maxX,cy:235-192*rate(p)/maxY,r:5,fill:colors[p.Cipher],tabindex:0});
  const desc=p.Name+" · "+bytes(p.Original)+" · "+names[p.Cipher]+" · "+fmt(p.NS/1000,3)+" µs · "+fmt(rate(p))+" MiB/s";
  svgNode(dot,"title",{},desc);dot.setAttribute("aria-label",desc);
 }
 table(el("points"),["Berkas","Algoritma","Ukuran asli","Kecepatan"],points.map(p=>[p.Name,names[p.Cipher],p.Original?bytes(p.Original):"Belum tersedia",p.NS>0?fmt(rate(p))+" MiB/s":p.Original?"Belum terukur":"Waktu enkripsi belum tersedia"]));
}
function summary(target,label,rows){
 if(!rows?.length){target.textContent="Pengukuran belum tersedia.";return;}
 table(target,[label,"Berkas","Tercepat","Overhead terkecil","DES lebih lambat (median)"],rows.map(r=>[r.Group,r.Files,r.Fastest,r.Smallest,r.Slower]));
}
const asymOps={keygen:"Pembuatan kunci",encrypt:"Enkripsi kunci berbagi",decrypt:"Dekripsi kunci berbagi"};
const showMs=v=>fmt(v,v<1?3:1)+" ms";
// rows: [{scheme, op, ms, tokens}] -> table + log-scale bar chart
function drawAsym(tableEl,chartEl,rows){
 const schemes=[...new Set(rows.map(x=>x.scheme))],ops=Object.keys(asymOps);
 const ms=(s,op)=>rows.find(x=>x.scheme===s&&x.op===op).ms;
 table(tableEl,["Skema",...Object.values(asymOps),"Panjang token"],schemes.map(s=>[s,...ops.map(op=>showMs(ms(s,op))),rows.find(x=>x.scheme===s).tokens+" karakter"]));
 const values=rows.map(x=>Math.max(x.ms,1e-4));
 const lo=Math.floor(Math.log10(Math.min(...values))),hi=Math.ceil(Math.log10(Math.max(...values)));
 const X=v=>130+520*(Math.log10(Math.max(v,1e-4))-lo)/Math.max(1,hi-lo),bar=16,group=schemes.length*bar+34,bottom=ops.length*group;
 chartEl.replaceChildren();
 const svg=svgNode(chartEl,"svg",{viewBox:"0 0 720 "+(bottom+30),role:"img","aria-label":"Waktu operasi kunci berbagi per skema, skala logaritmik"});
 for(let d=lo;d<=hi;d++){svgNode(svg,"line",{x1:X(10**d),x2:X(10**d),y1:10,y2:bottom,stroke:"#ddd"});svgNode(svg,"text",{x:X(10**d),y:bottom+18,"text-anchor":"middle"},fmt(10**d,4)+" ms");}
 ops.forEach((op,g)=>{
  const top=g*group+10;svgNode(svg,"text",{x:0,y:top+12,"font-weight":"bold"},asymOps[op]);
  schemes.forEach((s,i)=>{
   const y=top+22+i*bar,v=ms(s,op);
   svgNode(svg,"text",{x:122,y:y+11,"text-anchor":"end"},s);
   svgNode(svg,"rect",{x:130,y,width:Math.max(1,X(v)-130),height:bar-4,fill:s==="X25519"?"#008963":"#246acc","fill-opacity":s==="RSA-3072"||s==="X25519"?1:.55});
   svgNode(svg,"text",{x:X(v)+5,y:y+11},showMs(v));
  });
 });
}
async function savedAsym(){
 const r=await fetch("/assets/asym_cost.csv");
 if(!r.ok){el("asym-note").textContent="Belum ada hasil. Jalankan go run ./cmd/bench (run penuh), lalu jalankan ulang aplikasi.";return;}
 const [head,...lines]=(await r.text()).trim().split(/\r?\n/).map(l=>l.split(","));
 const rows=lines.map(l=>Object.fromEntries(head.map((h,i)=>[h,l[i]])));
 el("asym-note").textContent="Median dari "+rows[0].runs+" kali pengukuran per operasi, diukur terpisah dari server. Grafik memakai skala logaritmik: setiap garis bantu 10x lebih lama.";
 drawAsym(el("asym-table"),el("asym-chart"),rows.map(x=>({scheme:x.scheme,op:x.op,ms:1000*Number(x.median_s),tokens:x.token_chars})));
}
async function liveAsym(){
 const r=await fetch("/analytics/asym");if(r.redirected){location.assign(r.url);return;}
 if(!r.ok)throw Error();
 const run=await r.json(),button=el("asym-run").querySelector("button"),bar=el("asym-progress");
 const running=run.State==="running";
 button.disabled=running;bar.hidden=!running;bar.value=run.Progress;
 if(running){el("asym-status").textContent="Sedang mengukur di server... "+run.Progress+"%";setTimeout(()=>liveAsym().catch(failed),700);return;}
 if(run.State==="failed")el("asym-status").textContent="Pengukuran terakhir gagal. Coba jalankan lagi.";
 if(run.State==="done"&&run.Result){
  el("asym-status").textContent="Hasil langsung dari server ini, "+run.Finished+" · median dari "+run.Runs+" kali per operasi (lebih berderau daripada hasil laporan).";
  drawAsym(el("asym-live-table"),el("asym-live-chart"),run.Result.map(x=>({scheme:x.Scheme,op:x.Op,ms:x.MedianMS,tokens:x.TokenChars})));
 }
}
const failed=()=>el("asym-status").textContent="Status benchmark gagal dimuat.";
el("asym-run").addEventListener("submit",async event=>{
 event.preventDefault();
 const r=await fetch("/analytics/asym",{method:"POST",body:new URLSearchParams(new FormData(event.target))});
 if(r.status===409)el("asym-status").textContent="Benchmark sedang berjalan. Tunggu sampai selesai.";
 else if(!r.ok){el("asym-status").textContent="Benchmark gagal dimulai. Muat ulang halaman.";return;}
 liveAsym().catch(failed);
});
async function refresh(){
 const r=await fetch("/analytics/data");if(r.redirected){location.assign(r.url);return;}
 if(!r.ok)throw Error("Analitik gagal dimuat.");
 const data=await r.json();activity(data.activity);scatter(data.points);summary(el("by-type"),"Jenis",data.byType);summary(el("by-size"),"Ukuran",data.bySize);
}
refresh().catch(e=>el("analytics-error").textContent=e.message);
savedAsym().catch(()=>el("asym-note").textContent="Hasil benchmark asimetris gagal dimuat.");
liveAsym().catch(failed);

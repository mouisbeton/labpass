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
  const sources = {upload:"Unggahan",photo:"Foto",video:"Video",unknown:"Belum tersedia"};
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
async function refresh(){
 const r=await fetch("/analytics/data");if(r.redirected){location.assign(r.url);return;}
 if(!r.ok)throw Error("Analitik gagal dimuat.");
 const data=await r.json();activity(data.activity);scatter(data.points);summary(el("by-type"),"Jenis",data.byType);summary(el("by-size"),"Ukuran",data.bySize);
}
refresh().catch(e=>el("analytics-error").textContent=e.message);

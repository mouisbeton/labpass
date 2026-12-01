"use strict";
const original=document.querySelector('#original');
async function preview(){
 const response=await fetch(original.dataset.url);
 if(!response.ok||response.redirected)throw Error('Pratinjau gagal dimuat.');
 const blob=await response.blob(),type=blob.type.split(';')[0];
 const info=document.createElement('p');info.textContent=type+' · '+blob.size+' byte';original.append(info);
 if(['image/jpeg','image/png','image/gif','image/webp','video/mp4','video/webm','video/ogg'].includes(type)){
  const media=document.createElement(type.startsWith('image/')?'img':'video');
  const url=URL.createObjectURL(blob);media.src=url;media.controls=true;media.alt=original.dataset.name;media.style.maxWidth='100%';media.style.maxHeight='65vh';original.append(media);
  addEventListener('pagehide',()=>URL.revokeObjectURL(url),{once:true});return;
 }
 if(type==='application/pdf' && await blob.slice(0,5).text() === '%PDF-'){
  const frame=document.createElement('iframe');
  frame.title=original.dataset.name;
  frame.className='pdf-preview';
  const url=URL.createObjectURL(blob.slice(0,blob.size,'application/pdf'));
  frame.src=url;
  original.append(frame);
  addEventListener('pagehide',()=>URL.revokeObjectURL(url),{once:true});
  return;
 }
 const pre=document.createElement('pre');pre.style.whiteSpace='pre-wrap';pre.style.overflowWrap='anywhere';
 if(type.startsWith('text/')||['image/svg+xml','application/json','application/xml'].includes(type)){
  pre.textContent=await blob.slice(0,65536).text();if(blob.size>65536)pre.append('\n… (64 KiB pertama)');
 }else pre.textContent=Array.from(new Uint8Array(await blob.slice(0,64).arrayBuffer()),v=>v.toString(16).padStart(2,'0')).join(' ');
 original.append(pre);
}
if(original){
 const load=()=>preview().catch(e=>original.textContent=e.message);
 load();
 addEventListener('pageshow',event=>{
  if(event.persisted){original.replaceChildren();load();}
 });
}
let metrics;
function duration(ns){return ns<1?'Belum terukur':ns<1e6?(ns/1000).toLocaleString('id-ID')+' µs':(ns/1e6).toLocaleString('id-ID')+' ms';}
for(const button of document.querySelectorAll('[data-stats]')){
 const box=button.nextElementSibling,item=button.closest('[data-item]').dataset.item;
 let pinned=false;
 box.setAttribute('popover','manual');button.setAttribute('aria-expanded','false');
 function position(){
  const rect=button.getBoundingClientRect();box.style.left=Math.max(4,Math.min(rect.left,innerWidth-box.offsetWidth-8))+'px';
  box.style.top=(rect.bottom+3)+'px';
  box.style.maxHeight=Math.max(0,innerHeight-rect.bottom-8)+'px';
 }
 let hideTimer;
 const hide=()=>{clearTimeout(hideTimer);box.hidePopover?.();box.hidden=true;button.setAttribute('aria-expanded','false');};
 const hideUnlessPinned=()=>{if(!pinned){clearTimeout(hideTimer);hideTimer=setTimeout(hide,120);}};
 async function open(){
  clearTimeout(hideTimer);
  box.hidden=false;box.showPopover?.();position();button.setAttribute('aria-expanded','true');
  try{
   metrics??=fetch('/analytics/data').then(r=>r.json());const data=await metrics,{points}=data;
   const rows=points.filter(p=>p.ID===item),best=Math.min(...rows.filter(p=>p.NS>0).map(p=>p.NS));
   box.replaceChildren();
   if(!rows.some(p=>p.Original)){box.textContent='Waktu enkripsi belum tersedia';return;}
   if(data.verdicts?.[item]){const v=document.createElement('p');const b=document.createElement('strong');b.textContent=data.verdicts[item];v.append(b);box.append(v);}
   for(const p of rows){const line=document.createElement('p');line.textContent=p.Cipher+' · '+duration(p.NS)+(p.NS>0?' · '+(p.Original*1e9/1048576/p.NS).toFixed(2)+' MiB/s':'')+' · '+p.Encrypted+' byte (+'+(p.Encrypted-p.Original)+')'+(p.NS===best?' · Tercepat':'');box.append(line);}
   if(!box.hidden)position();
  }catch{metrics=null;box.textContent='Statistik gagal dimuat.';}
 }
 button.onmouseenter=button.onfocus=open;
 button.onmouseleave=hideUnlessPinned;
 button.onblur=()=>{if(!pinned&&!box.matches(':hover'))hide();};
 box.onmouseenter=()=>clearTimeout(hideTimer);
 box.onmouseleave=hideUnlessPinned;
 button.onclick=()=>{pinned=!pinned;if(pinned)open();else hide();};
 button.onkeydown=e=>{if(e.key==='Escape'){pinned=false;hide();}};
 const reposition=()=>{if(!box.hidden)position();};
 addEventListener('resize',reposition);
 addEventListener('scroll',reposition,{capture:true,passive:true});
}

"use strict";
// The consent box can only be ticked after the full text was shown and scrolled to its end.
// Without JavaScript the box works as before; the server still requires it either way.
const consentDialog = document.querySelector("#consent-dialog");
if (consentDialog) {
 const openConsent = document.querySelector("#open-consent");
 const box = document.querySelector("#consent-box");
 const text = consentDialog.querySelector(".consent-text");
 const accept = consentDialog.querySelector("#accept-consent");
 const progress = consentDialog.querySelector("#consent-progress");
 const hint = document.querySelector("#consent-hint");
 // A page re-rendered after an error keeps the box ticked: that reader already got through.
 let read = box.checked;
 const lock = () => {
  box.setAttribute("aria-disabled", String(!read));
  accept.disabled = !read;
 };
 const unlock = () => {
  if (read) return;
  read = true;
  lock();
  progress.textContent = "Anda sudah membaca seluruh ketentuan.";
  hint.textContent = "Ketentuan sudah dibaca.";
 };
 const atEnd = () => text.scrollTop + text.clientHeight >= text.scrollHeight - 4;
 const open = () => {
  consentDialog.showModal();
  // Text short enough to fit has nothing left to scroll.
  if (atEnd()) unlock();
 };
 lock();
 openConsent.addEventListener("click", open);
 text.addEventListener("scroll", () => { if (atEnd()) unlock(); });
 // Ticking before reading opens the text instead.
 box.addEventListener("click", event => {
  if (!read) {
   event.preventDefault();
   open();
  }
 });
 accept.addEventListener("click", () => {
  box.checked = true;
  consentDialog.close();
 });
 consentDialog.querySelector("#close-consent").addEventListener("click", () => consentDialog.close());
 consentDialog.addEventListener("close", () => (box.checked ? box : openConsent).focus());
}
// Ask before logging out. Without JavaScript the form still logs out directly.
const logoutForm = document.querySelector("#logout-form");
const logoutDialog = document.querySelector("#logout-dialog");
if (logoutForm && logoutDialog) {
 const logoutButton = logoutForm.querySelector("button");
 logoutForm.addEventListener("submit", event => {
  event.preventDefault();
  logoutDialog.showModal();
 });
 logoutDialog.querySelector("#logout-cancel").addEventListener("click", () => logoutDialog.close());
 logoutDialog.querySelector("#logout-confirm").addEventListener("click", () => logoutForm.submit());
 // A click on the backdrop lands on the dialog itself, not on its content.
 logoutDialog.addEventListener("click", event => { if (event.target === logoutDialog) logoutDialog.close(); });
 logoutDialog.addEventListener("close", () => logoutButton.focus());
}
// Show/hide toggle for every password field: an eye inside the field, open while the
// password is hidden (press to show it), crossed out while it is visible.
const eyeOpen='<svg viewBox="0 0 24 24" width="20" height="20" aria-hidden="true" focusable="false"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="3"/></svg>';
const eyeClosed='<svg viewBox="0 0 24 24" width="20" height="20" aria-hidden="true" focusable="false"><path d="M10.6 5.1A10.4 10.4 0 0 1 12 5c6.4 0 10 7 10 7a17.6 17.6 0 0 1-2.9 3.8M6.6 6.6A17.4 17.4 0 0 0 2 12s3.6 7 10 7a10 10 0 0 0 5.4-1.6"/><path d="M9.9 9.9a3 3 0 0 0 4.2 4.2"/><path d="M3 3l18 18"/></svg>';
for(const input of document.querySelectorAll('input[type=password]')){
 const name=(input.labels?.[0]?.textContent||'kata sandi').trim();
 const field=document.createElement('span');field.className='password-field';
 input.before(field);field.append(input);
 const button=document.createElement('button');button.type='button';button.className='reveal';
 button.setAttribute('aria-label','Tampilkan '+name.charAt(0).toLowerCase()+name.slice(1));
 const render=shown=>{button.innerHTML=shown?eyeClosed:eyeOpen;button.title=shown?'Sembunyikan':'Tampilkan';button.setAttribute('aria-pressed',String(shown));};
 button.onclick=()=>{const show=input.type==='password';input.type=show?'text':'password';render(show);input.focus();};
 render(false);
 field.append(button);
}
const accountForm=document.querySelector('.account form[method=post]');
if(accountForm && ['/login','/register'].includes(location.pathname)){
 if(location.pathname==='/register'){
  const {username,password,password_confirm}=accountForm.elements;
  accountForm.addEventListener('input',()=>{
   username.setCustomValidity(/^[a-z0-9_.-]{3,32}$/.test(username.value.trim().toLowerCase())&&!/\d{10}/.test(username.value)?'':'Periksa ketentuan nama pengguna.');
   password.setCustomValidity([...password.value].length>=12?'':'Kata sandi minimal 12 karakter.');
   password_confirm.setCustomValidity(password.value===password_confirm.value?'':'Konfirmasi kata sandi harus cocok.');
  });
 }
 accountForm.onsubmit=async event=>{
  event.preventDefault();const alert=document.querySelector('#form-error');
  try{const response=await fetch(location.pathname,{method:'POST',headers:{'X-Requested-With':'fetch'},body:new URLSearchParams(new FormData(accountForm))});
   if(response.redirected){location.assign(response.url);return;}
   const doc=new DOMParser().parseFromString(await response.text(),'text/html');
   alert.textContent=doc.querySelector('#form-error')?.textContent||'Formulir gagal dikirim. Muat ulang dan coba lagi.';
  }catch{alert.textContent='Koneksi gagal. Coba lagi.'}
 };
}

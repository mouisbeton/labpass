"use strict";
const consentDialog = document.querySelector("#consent-dialog");
if (consentDialog) {
 const openConsent = document.querySelector("#open-consent");
 openConsent.addEventListener("click", () => consentDialog.showModal());
 consentDialog.querySelector("#close-consent").addEventListener("click", () => consentDialog.close());
 consentDialog.addEventListener("close", () => openConsent.focus());
}
for(const input of document.querySelectorAll('input[type=password]')){
 const button=document.createElement('button');button.type='button';button.textContent='Lihat';
 button.setAttribute('aria-label','Lihat '+input.parentElement.textContent.trim());
 button.onclick=()=>{const show=input.type==='password';input.type=show?'text':'password';button.textContent=show?'Sembunyikan':'Lihat';button.setAttribute('aria-pressed',String(show));};
 input.parentElement.after(button);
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

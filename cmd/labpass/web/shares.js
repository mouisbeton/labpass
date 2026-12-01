"use strict";

const copyButton = document.querySelector("#copy-share-token");
const shareToken = document.querySelector("#share-token");
const copyStatus = document.querySelector("#copy-share-status");

copyButton.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(shareToken.value);
    copyStatus.textContent = "Token disalin.";
  } catch {
    shareToken.focus();
    shareToken.select();
    copyStatus.textContent = "Salin token yang sudah dipilih.";
  }
});

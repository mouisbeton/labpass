"use strict";

for (const row of document.querySelectorAll("[data-item]")) {
  row.querySelector("select").addEventListener("change", event => {
    const url = "/download/" + encodeURIComponent(row.dataset.item) + "/" + event.target.value;
    row.querySelector("[data-original]").href = url;
    row.querySelector("[data-encrypted]").href = url + "/encrypted";
  });
}
for (const form of document.querySelectorAll(".delete-file")) {
  form.addEventListener("submit", event => {
    if (!confirm("Hapus berkas beserta ketiga salinannya?")) event.preventDefault();
  });
}

const el = id => document.getElementById(id);
const form = el("upload");
const video = el("preview");
const statusText = el("camera-status");
const limit = 100 * 1024 * 1024;
let generation = 0;
let mode = "";
let stream, recorder, capture, objectURL;

function releaseStream() {
  if (stream) stream.getTracks().forEach(track => track.stop());
  stream = null;
  video.srcObject = null;
}
function reset() {
  generation++;
  if (recorder && recorder.state !== "inactive") recorder.stop();
  recorder = null;
  releaseStream();
  if (objectURL) URL.revokeObjectURL(objectURL);
  objectURL = null;
  capture = null;
  video.pause();
  video.removeAttribute("src");
  el("still").removeAttribute("src");
  video.controls = false;
  el("capture").hidden = true;
  statusText.textContent = "";
}
function buttons(stage) {
  el("take").hidden = stage !== "live";
  el("stop").hidden = stage !== "recording";
  el("retry").hidden = el("save").hidden = stage !== "ready";
}
function showCapture(blob, ticket) {
  if (ticket !== generation) return;
  releaseStream();
  if (!blob || !blob.size || blob.size > limit) {
    reset();
    statusText.textContent = "Hasil kamera kosong atau melebihi 100 MiB. Silakan ambil ulang.";
    return;
  }
  capture = blob;
  objectURL = URL.createObjectURL(blob);
  if (mode === "photo") {
    video.hidden = true;
    el("still").src = objectURL;
    el("still").hidden = false;
  } else {
    video.src = objectURL;
    video.controls = true;
  }
  buttons("ready");
  statusText.textContent = "Periksa pratinjau, lalu pilih Simpan atau Ambil ulang.";
}
async function openCamera(selected) {
  reset();
  mode = selected;
  const ticket = generation;
  el("capture").hidden = false;
  el("still").hidden = true;
  video.hidden = false;
  buttons("opening");
  el("take").textContent = mode === "photo" ? "Ambil foto sekarang" : "Mulai merekam";
  try {
    if (!navigator.mediaDevices?.getUserMedia) throw Error("Gunakan HTTPS atau localhost untuk mengakses kamera.");
    if (mode === "video" && !window.MediaRecorder) throw Error("Browser ini tidak mendukung rekaman video.");
    const tracks = await navigator.mediaDevices.getUserMedia({video: true, audio: false});
    if (generation !== ticket) { tracks.getTracks().forEach(t => t.stop()); return; }
    stream = tracks;
    video.srcObject = stream;
    await video.play();
    if (generation === ticket) buttons("live");
  } catch (error) {
    if (generation !== ticket) return;
    reset();
    const reason = {NotAllowedError: "Izin kamera ditolak.", NotFoundError: "Kamera tidak tersedia.", NotReadableError: "Kamera sedang digunakan."};
    statusText.textContent = (reason[error.name] || error.message) + " Anda tetap bisa mengunggah berkas.";
  }
}
function take() {
  const ticket = generation;
  if (mode === "photo") {
    const canvas = document.createElement("canvas");
    canvas.width = video.videoWidth;
    canvas.height = video.videoHeight;
    if (!canvas.width || !canvas.height) { statusText.textContent = "Tunggu hingga kamera siap."; return; }
    canvas.getContext("2d").drawImage(video, 0, 0);
    buttons("opening");
    canvas.toBlob(blob => showCapture(blob, ticket), "image/jpeg", 0.92);
    return;
  }
  try {
    const type = ["video/webm;codecs=vp8", "video/mp4", "video/webm"].find(t => MediaRecorder.isTypeSupported(t));
    const active = new MediaRecorder(stream, type ? {mimeType: type} : undefined);
    recorder = active;
    const chunks = [];
    let size = 0;
    active.ondataavailable = event => {
      if (ticket !== generation) return;
      size += event.data.size;
      if (size > limit) {
        reset();
        statusText.textContent = "Rekaman melebihi 100 MiB. Silakan rekam ulang.";
      } else if (event.data.size) chunks.push(event.data);
    };
    active.onerror = () => {
      if (ticket !== generation) return;
      reset();
      statusText.textContent = "Rekaman gagal. Coba lagi atau unggah berkas.";
    };
    active.onstop = () => showCapture(new Blob(chunks, {type: active.mimeType}), ticket);
    active.start(500);
    buttons("recording");
    statusText.textContent = "Sedang merekam video tanpa audio.";
  } catch (error) {
    reset();
    statusText.textContent = "Rekaman gagal dimulai. " + error.message;
  }
}
for (const button of document.querySelectorAll("[data-mode]")) button.onclick = () => openCamera(button.dataset.mode);
el("take").onclick = take;
el("stop").onclick = () => { if (recorder?.state === "recording") { buttons("opening"); recorder.stop(); } };
el("retry").onclick = () => openCamera(mode);
el("cancel").onclick = reset;
el("save").onclick = () => {
  if (!capture) return;
  const ext = mode === "photo" ? "jpg" : capture.type.includes("mp4") ? "mp4" : "webm";
  const dt = new DataTransfer();
  dt.items.add(new File([capture], mode + "-" + Date.now() + "." + ext, {type: capture.type}));
  el("file").files = dt.files;
  form.elements.source.value = mode;
  form.requestSubmit();
};
el("file").onchange = () => { form.elements.source.value = "upload"; reset(); };
form.onsubmit = event => {
  if (el("file").files[0]?.size > limit) {
    event.preventDefault();
    statusText.textContent = "Ukuran maksimum 100 MiB.";
  } else {
    releaseStream();
  }
};
window.addEventListener("pagehide", reset);

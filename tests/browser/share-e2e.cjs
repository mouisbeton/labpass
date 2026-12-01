// End-to-end check of Assignment 2's definition of done, in a real browser with three users
// (owner A, requester B, outsider C), each in its own browser context.
// Same environment variables as camera.cjs: LABPASS_BIN, CHROMIUM_BIN, optional PLAYWRIGHT_CORE.
//   go build -o labpass.exe ./cmd/labpass
//   node tests/browser/share-e2e.cjs
// Expiry is not covered here (a browser can't move the clock); portal_test.go covers it.
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { spawn } = require("node:child_process");
const { once } = require("node:events");
const { chromium } = require(process.env.PLAYWRIGHT_CORE || "playwright-core");

const sha256 = data => crypto.createHash("sha256").update(data).digest("hex");
const MARKER = "LABPASS-E2E-KTM-MARKER";
const PROFILE = { name: "Ani Pemilik E2E", nrp: "5025211999", phone: "081234567890", email: "ani.e2e@example.com" };

// A small PDF (the share viewer only previews files that start with %PDF-). The padding makes
// encryption last longer than the Windows timer resolution.
function ktmPDF() {
  return Buffer.from("%PDF-1.4\n% " + MARKER + "\n" + "% padding padding padding\n".repeat(20000) + "%%EOF\n");
}

async function login(page, origin, username, password) {
  await page.goto(origin + "/login");
  await page.locator("[name=username]").fill(username);
  await page.locator("[name=password]").fill(password);
  await page.getByRole("button", { name: "Masuk" }).click();
  await page.waitForURL("**/dashboard");
}

// Registers through the consent gate: open the terms, scroll to the end, "Saya setuju".
async function signUp(page, origin, username, password) {
  await page.goto(origin + "/register");
  await page.locator("[name=username]").fill(username);
  await page.locator("[name=password]").fill(password);
  await page.locator("[name=password_confirm]").fill(password);
  await page.locator("[name=age_confirmed]").check();
  await page.getByRole("button", { name: "Baca syarat dan ketentuan" }).click();
  const dialog = page.getByRole("dialog", { name: "Syarat dan ketentuan" });
  await dialog.locator(".consent-text").evaluate(el => { el.scrollTop = el.scrollHeight; });
  await dialog.getByRole("button", { name: "Saya setuju" }).click();
  assert.equal(await page.locator("[name=consent]").isChecked(), true);
  await page.getByRole("button", { name: "Daftar" }).click();
  await page.waitForURL("**/login");
  await login(page, origin, username, password);
}

async function changePassword(page, origin, oldPass, newPass) {
  await page.goto(origin + "/change-password");
  await page.locator("[name=old_password]").fill(oldPass);
  await page.locator("[name=new_password]").fill(newPass);
  await page.locator("[name=new_password_confirm]").fill(newPass);
  await page.getByRole("button", { name: "Simpan kata sandi" }).click();
  await page.waitForURL("**/dashboard");
}

async function importToken(page, origin, token) {
  await page.goto(origin + "/shares");
  await page.locator("main [name=token]").first().fill(token);
  await page.getByRole("button", { name: "Impor token" }).first().click();
  await page.waitForLoadState();
}

// B asks A for every item (file + profile); A approves; returns the share URL and token.
async function requestAndApprove(requester, owner, origin, purpose) {
  await requester.goto(origin + "/shares/new");
  await requester.locator("[name=owner]").fill("ani.owner");
  await requester.getByRole("button", { name: "Lihat pilihan" }).click();
  for (const box of await requester.locator("[name=items]").all()) await box.check();
  await requester.locator("[name=purpose]").fill(purpose);
  await requester.getByRole("button", { name: "Kirim permintaan" }).click();
  await requester.waitForURL(/\/shares\/[a-f0-9]{32}$/);
  const share = requester.url();
  await owner.goto(share);
  await owner.getByRole("button", { name: "Setujui" }).click();
  const token = await owner.locator("#share-token").inputValue();
  assert.match(token, /^LABPASS-SHARE-1\./);
  return { share, token };
}

// Items B can open on a share page: the file's content URL and the profile page URL.
async function sharedItems(page, share) {
  await page.goto(share);
  const links = await page.locator('main a[href*="/items/"]').evaluateAll(as => as.map(a => a.href));
  return { file: links.find(h => !h.endsWith("/items/profile")), profile: links.find(h => h.endsWith("/items/profile")) };
}

async function filesUnder(dir) {
  const out = [];
  for (const entry of await fs.readdir(dir, { withFileTypes: true })) {
    const p = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...await filesUnder(p));
    else out.push(p);
  }
  return out;
}

async function main() {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "labpass-share-e2e-"));
  const server = spawn(process.env.LABPASS_BIN, ["-data-dir", root, "-addr", "127.0.0.1:0"], { windowsHide: true });
  let browser;
  try {
    const [message] = await once(server.stderr, "data");
    const origin = message.toString().match(/http:\/\/127\.0\.0\.1:\d+/)?.[0];
    assert.ok(origin, message.toString());
    browser = await chromium.launch({ executablePath: process.env.CHROMIUM_BIN });
    const [aCtx, bCtx, cCtx] = [await browser.newContext(), await browser.newContext(), await browser.newContext()];
    const [A, B, C] = [await aCtx.newPage(), await bCtx.newPage(), await cCtx.newPage()];
    const pageErrors = [];
    for (const page of [A, B, C]) page.on("pageerror", error => pageErrors.push(error.message));
    const pass = { A: "ani-password-e2e-1", B: "budi-password-e2e-1", C: "citra-password-e2e-1" };
    await signUp(A, origin, "ani.owner", pass.A);
    await signUp(B, origin, "budi.requester", pass.B);
    await signUp(C, origin, "citra.outsider", pass.C);

    // A: profile + KTM.
    await A.goto(origin + "/profile");
    for (const [name, value] of Object.entries(PROFILE)) await A.locator("[name=" + name + "]").fill(value);
    await A.getByRole("button", { name: "Simpan profil" }).click();
    await A.waitForURL("**/dashboard");
    const pdf = ktmPDF();
    await A.locator("#file").setInputFiles({ name: "KTM.pdf", mimeType: "application/pdf", buffer: pdf });
    await A.getByRole("button", { name: "Unggah berkas" }).click();
    await A.getByRole("link", { name: "Lihat & bandingkan" }).waitFor();

    // 1. B requests KTM + profile, A approves and gets the token to send by WhatsApp.
    const first = await requestAndApprove(B, A, origin, "Validasi KTM dan profil sebelum pendaftaran wajah");

    // 2. A token with one changed character is refused, and so is the real token for C.
    const i = first.token.length - 20;
    const tampered = first.token.slice(0, i) + (first.token[i] === "A" ? "B" : "A") + first.token.slice(i + 1);
    await importToken(B, origin, tampered);
    await B.locator("#form-error").waitFor();
    assert.equal((await sharedItems(B, first.share)).file, undefined, "tampered token gave access");
    await importToken(C, origin, first.token);
    await C.locator("#form-error").waitFor();
    assert.equal((await C.goto(first.share)).status(), 404, "outsider sees the share");

    // 3. B imports the real token: the file matches the original byte for byte (SHA-256), and
    //    the profile is readable.
    await importToken(B, origin, first.token);
    const items = await sharedItems(B, first.share);
    assert.ok(items.file && items.profile, "shared items missing after import");
    await B.goto(items.file);
    await B.locator("iframe.pdf-preview").waitFor();
    const content = new URL(await B.getByRole("link", { name: "Unduh" }).getAttribute("href"), origin).href;
    const download = async () => (await bCtx.request.get(content)).body();
    assert.equal(sha256(await download()), sha256(pdf), "shared file differs from the original");
    await B.goto(items.profile);
    await B.getByText(PROFILE.name).first().waitFor();
    assert.equal((await cCtx.request.get(content)).status(), 404, "outsider downloads the shared file");

    // 4. A changes password, then B changes password and logs in again: the share still works.
    await changePassword(A, origin, pass.A, pass.A = "ani-password-e2e-2");
    assert.equal(sha256(await download()), sha256(pdf), "share broke after the owner's password change");
    await changePassword(B, origin, pass.B, pass.B = "budi-password-e2e-2");
    await bCtx.clearCookies();
    await login(B, origin, "budi.requester", pass.B);
    assert.equal(sha256(await download()), sha256(pdf), "share broke after the requester's password change");

    // 5. A sees in the access log that B opened the items.
    await A.goto(first.share);
    await A.getByText(/budi\.requester · viewed/).first().waitFor();

    // 6. Nothing personal is stored in plaintext: profile, e-mail and the KTM's content are
    //    absent from the database (incl. its WAL file) and every blob.
    const stored = await filesUnder(root);
    assert.ok(stored.some(f => f.endsWith("labaccess.db")) && stored.some(f => f.includes("blobs")), "nothing to scan");
    for (const file of stored) {
      const raw = await fs.readFile(file);
      for (const secret of [PROFILE.name, PROFILE.email, PROFILE.nrp, MARKER]) {
        assert.equal(raw.includes(secret), false, secret + " in plaintext in " + path.relative(root, file));
      }
    }

    // 7. Revoke: B gets 404.
    await A.getByRole("button", { name: "Cabut akses" }).click();
    await A.getByText(/Dicabut/).first().waitFor();
    assert.equal((await bCtx.request.get(content)).status(), 404, "file still readable after revoke");
    assert.equal((await bCtx.request.get(items.profile)).status(), 404, "profile still readable after revoke");

    // 8. A new share, then A withdraws consent: B loses access and the share is gone.
    const second = await requestAndApprove(B, A, origin, "Validasi ulang");
    await importToken(B, origin, second.token);
    const again = await sharedItems(B, second.share);
    assert.equal((await bCtx.request.get(again.profile)).status(), 200);
    await A.goto(origin + "/withdraw-consent");
    await A.locator("[name=password]").fill(pass.A);
    await A.getByRole("button", { name: "Tarik persetujuan dan hapus data" }).click();
    await A.waitForURL("**/login");
    assert.equal((await bCtx.request.get(again.profile)).status(), 404, "profile readable after withdrawal");
    assert.equal((await B.goto(second.share)).status(), 404, "share left after withdrawal");
    await B.goto(origin + "/shares");
    assert.equal(await B.getByText("ani.owner").count(), 0, "withdrawn owner still listed");

    assert.deepEqual(pageErrors, []);
    console.log("LabPass end-to-end sharing test passed");
  } finally {
    if (browser) await browser.close();
    if (server.exitCode === null) {
      server.kill();
      await once(server, "exit");
    }
    await fs.rm(root, { recursive: true, force: true });
  }
}

main().catch(error => { console.error(error); process.exitCode = 1; });

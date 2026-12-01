// Uses the same environment variables as camera.cjs.
const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { spawn } = require("node:child_process");
const { once } = require("node:events");
const { chromium } = require(process.env.PLAYWRIGHT_CORE || "playwright-core");

function fixturePDF() {
  const content = "BT /F1 16 Tf 24 120 Td (LabPass PDF) Tj ET\n";
  const objects = [
    "<< /Type /Catalog /Pages 2 0 R >>",
    "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
    "<< /Length " + content.length + " >>\nstream\n" + content + "endstream",
    "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
  ];
  let text = "%PDF-1.4\n";
  const offsets = objects.map((object, index) => {
    const offset = text.length;
    text += (index + 1) + " 0 obj\n" + object + "\nendobj\n";
    return offset;
  });
  // Let encryption exceed the timer resolution even on fast Windows hosts.
  text += ("% " + "fixture ".repeat(8) + "\n").repeat(16000);
  const start = text.length;
  text += "xref\n0 " + (objects.length + 1) + "\n0000000000 65535 f \n";
  for (const offset of offsets) text += String(offset).padStart(10, "0") + " 00000 n \n";
  return Buffer.from(text + "trailer\n<< /Size " + (objects.length + 1) + " /Root 1 0 R >>\nstartxref\n" + start + "\n%%EOF\n");
}

async function signUp(page, origin, username) {
  const password = "labpass-browser-fixture";
  await page.goto(origin + "/register");
  await page.locator("[name=username]").fill(username);
  await page.locator("[name=password]").fill(password);
  await page.locator("[name=password_confirm]").fill(password);
  await page.locator("[name=age_confirmed]").check();
  await page.locator("[name=consent]").check();
  await page.getByRole("button", { name: "Daftar" }).click();
  await page.waitForURL("**/login");
  await page.locator("[name=username]").fill(username);
  await page.locator("[name=password]").fill(password);
  await page.getByRole("button", { name: "Masuk" }).click();
  await page.waitForURL("**/dashboard");
}

async function main() {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "labpass-share-browser-"));
  const server = spawn(process.env.LABPASS_BIN, ["-data-dir", root, "-addr", "127.0.0.1:0"], { windowsHide: true });
  let browser;
  try {
    const [message] = await once(server.stderr, "data");
    const origin = message.toString().match(/http:\/\/127\.0\.0\.1:\d+/)?.[0];
    assert.ok(origin, message.toString());
    browser = await chromium.launch({ executablePath: process.env.CHROMIUM_BIN });
    const ownerContext = await browser.newContext({ permissions: ["clipboard-read", "clipboard-write"] });
    const requesterContext = await browser.newContext();
    const owner = await ownerContext.newPage();
    const requester = await requesterContext.newPage();
    const pageErrors = [];
    for (const page of [owner, requester]) page.on("pageerror", error => pageErrors.push(error.message));
    await owner.setViewportSize({ width: 320, height: 360 });
    await owner.goto(origin + "/register");
    const consent = owner.locator("[name=consent]");
    const age = owner.locator("[name=age_confirmed]");
    const open = owner.getByRole("button", { name: "Baca selengkapnya" });
    const dialog = owner.getByRole("dialog", { name: "Syarat dan ketentuan" });
    assert.equal(await consent.evaluate(input => input.validity.valueMissing), true);
    assert.equal(await age.evaluate(input => input.validity.valueMissing), true);
    await owner.getByText(/Gunakan 3–32/).waitFor();
    await age.check();
    await open.click();
    await dialog.getByText(/Untuk pendaftaran akses lab.*hubungi asisten lab/).waitFor();
    assert.ok(await dialog.locator(".consent-text").evaluate(element => {
      element.scrollTop = element.scrollHeight;
      return element.scrollTop > 0 && element.scrollHeight > element.clientHeight;
    }));
    await dialog.getByRole("button", { name: "Tutup" }).click();
    assert.equal(await open.evaluate(button => button === document.activeElement), true);
    assert.equal(await consent.isChecked(), false);
    await consent.check();
    await open.click();
    await owner.keyboard.press("Escape");
    await dialog.waitFor({ state: "hidden" });
    assert.equal(await open.evaluate(button => button === document.activeElement), true);
    assert.equal(await consent.isChecked(), true);
    assert.equal(await age.isChecked(), true);
    await owner.setViewportSize({ width: 1024, height: 550 });
    await signUp(owner, origin, "owner.browser");
    await signUp(requester, origin, "requester.browser");

    await owner.goto(origin + "/profile");
    for (const [name, value] of Object.entries({
      name: "Pengguna Uji", nrp: "1234567890", phone: "08123456789", email: "student@example.com",
    })) await owner.locator("[name=" + name + "]").fill(value);
    await owner.getByRole("button", { name: "Simpan profil" }).click();
    await owner.waitForURL("**/dashboard");
    await owner.goto(origin + "/profile");
    await owner.getByRole("heading", { name: "Perbandingan enkripsi profil" }).waitFor();
    const comparison = owner.locator(".profile-comparison");
    await comparison.getByText("Pengguna Uji", { exact: true }).waitFor();
    assert.equal(await comparison.locator("code").count(), 3);

    const pdf = fixturePDF();
    await owner.goto(origin + "/dashboard");
    await owner.locator("#file").setInputFiles({ name: "KTM.pdf", mimeType: "application/pdf", buffer: pdf });
    await owner.getByRole("button", { name: "Unggah berkas" }).click();
    const compare = owner.getByRole("link", { name: "Lihat & bandingkan" });
    await compare.waitFor();
    const stats = owner.getByRole("button", { name: "Statistik" });
    await stats.hover();
    const popover = owner.locator(".file-stats");
    await popover.waitFor();
    assert.ok((await popover.boundingBox()).y >= (await stats.boundingBox()).y + (await stats.boundingBox()).height);
    await popover.getByText(/aes-gcm ·/).waitFor();
    const popoverRect = await popover.boundingBox();
    assert.ok(popoverRect.y + popoverRect.height <= 550);
    await compare.click();
    const preview = owner.locator("iframe.pdf-preview");
    await preview.waitFor();
    assert.match(await preview.getAttribute("src"), /^blob:/);
    await owner.getByText(/byte · SHA-256/).first().waitFor();
    const primaryPDF = owner.getByRole("link", { name: "Unduh file asli" });
    const primaryDownload = new URL(await primaryPDF.getAttribute("href"), origin);
    assert.deepEqual(await (await ownerContext.request.get(primaryDownload.href)).body(), pdf);
    const analyticsScript = await (await ownerContext.request.get(origin + "/assets/analytics.js")).text();
    assert.match(analyticsScript, / · .*µs/);
    await owner.goto(origin + "/analytics");
    await owner.getByRole("heading", { name: "Analitik" }).first().waitFor();
    const point = owner.locator("#chart circle").first();
    await point.waitFor({ state: "attached" });
    assert.match(await point.getAttribute("aria-label"), / · .*µs/);

    await requester.goto(origin + "/shares/new");
    await requester.locator("[name=owner]").fill("owner.browser");
    await requester.getByRole("button", { name: "Lihat pilihan" }).click();
    for (const checkbox of await requester.locator("[name=items]").all()) await checkbox.check();
    await requester.locator("[name=purpose]").fill("Validasi KTM dan profil");
    await requester.getByRole("button", { name: "Kirim permintaan" }).click();
    await requester.waitForURL(/\/shares\/[a-f0-9]{32}$/);
    const detail = requester.url();
    await owner.goto(detail);
    await owner.getByText(/^KTM\.pdf · /).waitFor();
    await owner.getByRole("button", { name: "Setujui" }).click();
    await owner.getByRole("button", { name: "Salin", exact: true }).click();
    const token = await owner.locator("#share-token").inputValue();
    await owner.getByText("Token disalin.", { exact: true }).waitFor();
    assert.equal(await owner.evaluate(() => navigator.clipboard.readText()), token);

    // Transfer the copied token between isolated browser contexts.
    await requester.reload();
    await requester.locator("[name=token]").fill(token);
    await requester.getByRole("button", { name: "Impor token" }).click();
    await requester.locator("main").getByRole("link", { name: /^Berkas/ }).click();
    await requester.locator("iframe.pdf-preview").waitFor();
    const content = new URL(await requester.getByRole("link", { name: "Unduh" }).getAttribute("href"), origin).href;
    assert.deepEqual(await (await requesterContext.request.get(content)).body(), pdf);
    await requester.goto(detail);
    await requester.getByRole("link", { name: "Profil", exact: true }).last().click();
    await requester.getByText(/Pengguna Uji/).waitFor();
    await owner.reload();
    await owner.getByText(/viewed/).first().waitFor();
    await owner.getByRole("button", { name: "Cabut akses" }).click();
    await owner.getByText(/Dicabut/).first().waitFor();
    assert.equal((await requesterContext.request.get(content)).status(), 404);
    assert.deepEqual(pageErrors, []);
    console.log("LabPass sharing browser test passed");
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

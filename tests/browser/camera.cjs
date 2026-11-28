// Run with Playwright Core, a Chromium executable and a built LabPass binary.
const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const {spawn} = require("node:child_process");
const {once} = require("node:events");
const {chromium} = require(process.env.PLAYWRIGHT_CORE || "playwright-core");

async function main() {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "labpass-browser-"));
  const server = spawn(process.env.LABPASS_BIN, ["-data-dir", root, "-addr", "127.0.0.1:0"], {windowsHide:true});
  let browser;
  try {
    const [message] = await once(server.stderr, "data");
    const origin = message.toString().match(/http:\/\/127\.0\.0\.1:\d+/)?.[0];
    assert.ok(origin, message.toString());
    browser = await chromium.launch({executablePath:process.env.CHROMIUM_BIN, args:["--use-fake-device-for-media-stream"]});
    const context = await browser.newContext({permissions:["camera"]});
    const page = await context.newPage();
    const pageErrors = [];
    page.on("pageerror", err => pageErrors.push(err.message));
    await page.goto(origin + "/register");
    await page.locator("[name=username]").fill("camera.tester");
    for (const name of ["password","password_confirm"]) await page.locator("[name="+name+"]").fill("pass-browser-fixture");
    await page.locator("[name=age_confirmed]").check();
    await page.locator("[name=consent]").check();
    await page.getByRole("button",{name:"Daftar"}).click();
    await page.waitForURL("**/login");
    await page.locator("[name=username]").fill("camera.tester");
    const passField=page.locator("[name=password]");
    await passField.fill("salah");
    await page.getByRole("button",{name:"Lihat Kata sandi"}).click();
    assert.equal(await passField.getAttribute("type"),"text");
    await page.getByRole("button",{name:"Masuk"}).click();
    await page.locator("#form-error").filter({hasText:"salah"}).waitFor();
    assert.equal(await passField.inputValue(),"salah");
    await page.locator("[name=password]").fill("pass-browser-fixture");
    await page.getByRole("button",{name:"Masuk"}).click();
    await page.waitForURL("**/dashboard");
    const stats = async () => (await (await context.request.get(origin+"/analytics/data")).json()).activity;
    await page.getByRole("button",{name:"Ambil foto",exact:true}).click();
    await page.locator("#take").click();
    await page.locator("#retry").click();
    await page.locator("#take").click();
    await page.locator("#cancel").click();
    assert.equal((await stats()).Files,0);
    await page.getByRole("button",{name:"Ambil foto",exact:true}).click();
    await page.locator("#take").click();
    await page.locator("#save").click();
    await page.waitForSelector("[data-item]");
    let a = await stats();
    assert.equal(a.Files,1);assert.equal(a.Sources.photo,1);

    await page.getByRole("button",{name:"Rekam video",exact:true}).click();
    await page.locator("#take").click();
    await page.waitForTimeout(1150); // allow two MediaRecorder timeslices
    await page.locator("#stop").click();
    await page.locator("#save").waitFor({state:"visible"});
    assert.equal((await stats()).Files,1);
    await page.locator("#save").click();
    await page.waitForFunction(() => document.querySelectorAll("[data-item]").length === 2);

    for(const [filename,selector] of [["photo-","#original img"],["video-","#original video"]]){
      const mediaRow=page.locator("[data-item]").filter({hasText:filename});
      await mediaRow.getByRole("link",{name:"Lihat & bandingkan"}).click();
      await page.locator(selector).waitFor();
      if(filename==="photo-"){
        await page.waitForFunction(()=>document.querySelectorAll(".payload-image").length===3 && [...document.querySelectorAll(".payload-image")].every(img=>img.complete && img.naturalWidth===1024));
        const heights=await page.locator(".payload-image").evaluateAll(images=>images.map(img=>img.naturalHeight));
        assert.equal(new Set(heights).size,1);
      }else{assert.equal(await page.locator(".payload-image").count(),0);await page.getByText(/Sampel payload/).first().waitFor();}
      await page.getByRole("link",{name:"Berkas saya"}).click();
    }
    const noJS=await browser.newContext({javaScriptEnabled:false});
    const fallback=await noJS.newPage();
    await fallback.goto(origin+"/register");
    await fallback.locator("[name=username]").fill("camera.tester");
    for(const field of ["password","password_confirm"])await fallback.locator("[name="+field+"]").fill("duplicate-password");
    for(const field of ["age_confirmed","consent"])await fallback.locator("[name="+field+"]").check();
    await fallback.getByRole("button",{name:"Daftar"}).click();
    await fallback.locator("#form-error").filter({hasText:"sudah digunakan"}).waitFor();
    assert.equal(await fallback.locator("[name=username]").inputValue(),"camera.tester");
    assert.ok(await fallback.locator("[name=consent]").isChecked());
    assert.equal(await fallback.locator("[name=password]").inputValue(),"");
    await noJS.close();
    const denied = await browser.newContext({storageState:await context.storageState()});
    const cdp = await denied.newCDPSession(await denied.newPage());
    const {targetInfo} = await cdp.send("Target.getTargetInfo");
    await cdp.send("Browser.setPermission", {permission:{name:"camera"},setting:"denied",origin,browserContextId:targetInfo.browserContextId});
    const deniedPage = denied.pages()[0];
    await deniedPage.goto(origin+"/dashboard");
    await deniedPage.locator("[data-mode=photo]").click();
    await deniedPage.getByText(/Izin kamera ditolak/).waitFor();
    assert.equal(await deniedPage.locator("#file").isEnabled(),true);
    await denied.close();
    const original = Buffer.from("ordinary upload\n");
    await page.locator("#file").setInputFiles({name:"report.txt",mimeType:"text/plain",buffer:original});
    await page.getByRole("button",{name:"Unggah berkas"}).click();
    const row = page.locator("[data-item]").filter({hasText:"report.txt"});
    await row.waitFor();
    await row.locator("select").selectOption("rc4");
    for (const [selector,encrypted] of [["[data-original]",false],["[data-encrypted]",true]]) {
      const downloadPromise = page.waitForEvent("download");
      await row.locator(selector).click();
      const dl = await downloadPromise;
      const contents = await fs.readFile(await dl.path());
      if (encrypted) {assert.match(dl.suggestedFilename(),/\.rc4\.enc$/);assert.equal(contents.toString("ascii",0,4),"LAC1");}
      else {assert.equal(dl.suggestedFilename(),"report.txt");assert.deepEqual(contents,original);}
    }
    a=await stats();
    assert.deepEqual(a.Sources,{upload:1,photo:1,video:1});
    assert.equal(a.Measured,3);assert.equal(a.Ciphers.length,3);
    assert.ok(a.EncryptedBytes>3*a.OriginalBytes);
    const tooLarge = await page.evaluate(async () => {
      const file = new File([new ArrayBuffer(100*1024*1024+1)],"large.webm",{type:"video/webm"});
      const dt = new DataTransfer();dt.items.add(file);document.querySelector("#file").files = dt.files;
      document.querySelector("#upload").requestSubmit();
      const form = new FormData(document.querySelector("#upload"));
      const response = await fetch("/upload",{method:"POST",body:form});
      return [document.querySelector("#camera-status").textContent,response.status];
    });
    assert.match(tooLarge[0],/100 MiB/);assert.equal(tooLarge[1],413);assert.equal((await stats()).Files,3);

    await page.getByRole("link",{name:"Analitik"}).click();
    await page.waitForFunction(() => document.querySelector("#file-count")?.textContent==="3");
    await page.waitForSelector("#points tbody tr");
    const pointData=(await (await context.request.get(origin+"/analytics/data")).json()).points;
    assert.equal(pointData.length,9);
    assert.equal(await page.locator("#chart svg circle").count(),pointData.filter(p=>p.NS>0).length);
    await page.getByRole("link",{name:"Berkas saya"}).click();
    const textRow=page.locator("[data-item]").filter({hasText:"report.txt"});
    await textRow.locator("[data-stats]").hover();
    await textRow.locator(".file-stats p").first().waitFor();
    assert.equal(await textRow.locator(".file-stats p").count(),3);
    await textRow.getByRole("link",{name:"Lihat & bandingkan"}).click();
    await page.getByText("Ketiga salinan berbeda.",{exact:false}).waitFor();
    await page.locator("#original pre").waitFor();
    assert.equal(await page.locator("#original pre").textContent(),original.toString());
    assert.equal(await page.locator("article").count(),3);
    assert.deepEqual(pageErrors,[]);
    console.log("Browser OK: photo, retake, cancellation, video, permission denial, upload limit, both downloads, private metrics and per-file statistics and comparison.");
  } finally {
    if (browser) await browser.close();
    if (server.exitCode===null) {const ended=once(server,"exit");server.kill();await ended;}
    await fs.rm(root,{recursive:true,force:true});
  }
}
main().catch(error=>{console.error(error);process.exitCode=1;});

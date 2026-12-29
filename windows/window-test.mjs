// Uses the real window on Windows the way a person does: opens the list of adapters with the mouse,
// picks one, and looks at what is in the target field. WebView2 can be driven from outside through its
// debugging port, which is only open when it is asked for, as here.
// Only for a computer that is thrown away afterwards: it opens that port for the program from then on.
// node windows/window-test.mjs PROGRAM FOLDER
import { spawn, execFileSync } from "node:child_process";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { basename, join, resolve } from "node:path";

const program = resolve(process.argv[2]);
const folder = resolve(process.argv[3]);
const data = join(folder, "data");
const port = 9333;
rmSync(data, { recursive: true, force: true });
mkdirSync(data, { recursive: true });
writeFileSync(join(data, "config.toml"), 'notice_dismissed = true\n');
console.log(execFileSync(program, ["--data-dir", data, "interfaces"], { encoding: "utf8" }));

const wait = (ms) => new Promise((done) => setTimeout(done, ms));
// A program with administrator rights, as on GitHub, does not listen to WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS.
for (const root of ["HKLM", "HKCU"]) {
  execFileSync("reg", ["add", `${root}\\SOFTWARE\\Policies\\Microsoft\\Edge\\WebView2\\AdditionalBrowserArguments`,
    "/v", basename(program), "/t", "REG_SZ", "/d", `--remote-debugging-port=${port} --remote-allow-origins=*`, "/f"]);
}
const app = spawn(program, ["--data-dir", data], { stdio: "inherit" });
let failed = 0;
try {
  let page;
  for (let i = 0; i < 60 && !page; i++) {
    await wait(1000);
    const list = await fetch(`http://127.0.0.1:${port}/json`).then((r) => r.json()).catch(() => []);
    page = list.find((one) => one.type === "page");
  }
  if (!page) {
    console.log("exit code of the program:", app.exitCode);
    const list = `Get-CimInstance Win32_Process | Where-Object Name -match 'webview2|harms' | Select-Object -ExpandProperty CommandLine`;
    console.log(execFileSync("powershell", ["-Command", list], { encoding: "utf8" }));
    const all = await fetch(`http://127.0.0.1:${port}/json`).then((r) => r.text()).catch(String);
    console.log("pages:", all);
    const picture = `Add-Type -AssemblyName System.Windows.Forms, System.Drawing;
      $b = New-Object Drawing.Bitmap 1400, 1000;
      [Drawing.Graphics]::FromImage($b).CopyFromScreen(0, 0, 0, 0, $b.Size); $b.Save('${join(folder, "desktop.png")}')`;
    execFileSync("powershell", ["-Command", picture]);
    throw new Error("the window did not open");
  }
  const socket = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((done, bad) => { socket.onopen = done; socket.onerror = bad; });
  const answers = new Map();
  let number = 0;
  socket.onmessage = (event) => {
    const answer = JSON.parse(event.data);
    answers.get(answer.id)?.(answer);
  };
  const send = (method, params = {}) => new Promise((done, bad) => {
    const id = ++number;
    const late = setTimeout(() => bad(new Error(`no answer to ${method}`)), 20000);
    answers.set(id, (answer) => {
      clearTimeout(late);
      answer.error ? bad(new Error(`${method}: ${answer.error.message}`)) : done(answer.result);
    });
    socket.send(JSON.stringify({ id, method, params }));
  });
  const js = async (expression) => {
    const { result, exceptionDetails } = await send("Runtime.evaluate", { expression, returnByValue: true });
    if (exceptionDetails) throw new Error(exceptionDetails.exception?.description ?? exceptionDetails.text);
    return result.value;
  };
  const click = async (element) => {
    const at = await js(`(() => { const e = ${element}; e.scrollIntoView({ block: "center" });
      const r = e.getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; })()`);
    for (const type of ["mousePressed", "mouseReleased"]) {
      await send("Input.dispatchMouseEvent", { type, ...at, button: "left", clickCount: 1 });
    }
    await wait(700);
  };
  const codes = { Home: 36, ArrowDown: 40, Escape: 27 };
  const press = async (key) => {
    const about = { key, code: key, windowsVirtualKeyCode: codes[key] };
    await send("Input.dispatchKeyEvent", { type: "keyDown", ...about });
    await send("Input.dispatchKeyEvent", { type: "keyUp", ...about });
    await wait(150);
  };
  const button = (text) => `[...document.querySelectorAll("button")].find((b) => b.textContent.trim() === "${text}")`;
  const select = `document.getElementById("send-from")`;
  const targets = () => js(`document.getElementById("targets").value`);
  const picture = async (name) => {
    const { data: image } = await send("Page.captureScreenshot");
    writeFileSync(join(folder, `${name}.png`), Buffer.from(image, "base64"));
  };
  // The open list is a window of its own that takes no keys from here, so the keys go to the closed one.
  const pick = async (index) => {
    await js(`${select}.focus()`);
    await press("Home");
    for (let i = 0; i < index; i++) await press("ArrowDown");
    await wait(900);
  };
  const look = async () => {
    await click(select);
    await press("Escape");
    await wait(900);
  };
  const type = async (text) => {
    await click(`document.getElementById("targets")`);
    await js(`document.getElementById("targets").select()`);
    await send("Input.insertText", { text });
    await wait(300);
  };
  const report = async (step, good) => {
    const now = await targets();
    const chosen = await js(`${select}.selectedOptions[0].textContent`);
    const said = await js(`document.querySelector('[role="status"]')?.textContent ?? ""`);
    const ok = good(now);
    if (!ok) failed++;
    console.log(`${ok ? "ok  " : "BAD "} ${step}: targets "${now}", adapter "${chosen}", message "${said}"`);
    if (!ok) await picture(`bad-${failed}`);
  };

  // Nobody sits at this computer, so the window may not be in front, and then it gets no keys.
  await send("Page.bringToFront");
  await send("Emulation.setFocusEmulationEnabled", { enabled: true });
  await wait(2000);
  console.log(await js("navigator.userAgent"));
  if (!(await js(`!!${select}`))) await click(`[...document.querySelectorAll("summary")].find((s) => s.textContent.includes("More options"))`);
  const options = await js(`[...${select}.options].map((o) => o.textContent)`);
  console.log(options);
  const range = (text) => text.match(/\((\d+\.\d+\.\d+\.\d+\/\d+)/)?.[1];
  await picture("start");
  for (let index = options.length - 1; index >= 0; index--) {
    const wanted = range(options[index]);
    if (!wanted) continue;
    // Something else first, so that this is a change.
    await pick(index === 0 ? 1 : 0);
    await type("192.0.2.7");
    await report("typed", (now) => now === "192.0.2.7");
    await pick(index);
    await report(`picked ${index}`, (now) => now === wanted);
    await click(button("Clear"));
    await report("Clear", (now) => now === "");
    await look();
    await report(`opened the list at ${index} again`, (now) => now === wanted);
    await type("192.0.2.7");
    await click(button("My network"));
    await report("My network", (now) => now === wanted);
  }
  await picture("end");
  socket.close();
} catch (error) {
  failed++;
  console.log(error);
} finally {
  app.kill();
}
process.exit(failed ? 1 : 0);

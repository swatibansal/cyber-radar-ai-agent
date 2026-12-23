// Automated draft of the demo video, following cyber-radar-demo-kit.html shot for shot.
// Headless Chromium (Playwright) drives the extension pages and the slide deck; macOS `say`
// narrates; ffmpeg joins the clips. Dev-only; nothing here ships in the extension.
//
//   cd docs/demo && npm install --no-save playwright@1.49.1 ffmpeg-static   # one-off, ~200 MB incl. Chromium
//   node record-demo.mjs narrate    -> .record/narr/*.aiff (VOICE=Samantha by default)
//   node record-demo.mjs shots      -> .record/shots/*.png, a quick layout check
//   node record-demo.mjs record     -> .record/raw/*.webm, one per shot (about 4 minutes, headless)
//   node record-demo.mjs assemble   -> ../../dist/cyber-radar-demo-draft.mp4 (the copy committed in this folder is a smaller re-encode: crf 27, 96k AAC)
//
// Limits of the draft: no API key is entered, so shots 6 and 8 show the Live setup state rather than
// a real key save and a live run; Chrome OS notifications are not captured. Re-record those shots by hand.
import { chromium } from 'playwright';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..', '..');
const EXT = path.join(ROOT, 'extension');
const KIT = 'file://' + path.join(HERE, 'cyber-radar-demo-kit.html');
const WORK = HERE;
const OUT = path.join(WORK, '.record');
const RAW = path.join(OUT, 'raw'), NARR = path.join(OUT, 'narr'), SHOTS_DIR = path.join(OUT, 'shots'), CLIPS = path.join(OUT, 'clips');
const PROFILE = path.join(WORK, 'profile');
const FFMPEG = path.join(WORK, 'node_modules/ffmpeg-static/ffmpeg'); // ffmpeg-static ships the binary
const VOICE = process.env.VOICE ?? 'Samantha';
const MODE = process.argv[2] ?? 'shots';
for (const d of [OUT, RAW, NARR, SHOTS_DIR, CLIPS]) fs.mkdirSync(d, { recursive: true });

// Shot list and narration: verbatim from the demo kit. lead = silence before speech, tail = hold after.
const SHOTS = [
  { id: '01-title', lead: 4, tail: 0.8, say: "Every week there are hundreds of security advisories. Maybe two of them matter to you. Cyber Radar is a Chrome extension that reads the official sources and notifies you only when something is new, verified, and critical. It uses an AI model with your own API key, and there's no server behind it." },
  { id: '02-problem', lead: 0.8, tail: 0.8, say: "Most alert feeds fail in one of two ways. They send everything, so you stop reading. Or they send a score, like CVSS 9.8, which says nothing about whether you can act. Cyber Radar asks three questions: is this confirmed by an official source, does it affect products like mine, and is there a concrete action I can take today?" },
  { id: '03-demo-run', lead: 0.8, tail: 1.2, say: "It installs in Demo mode, so you can see what an alert looks like before adding a key. I'll run a check. It fetches advisories, verifies them, checks history, and… there it is: one notification, clearly marked demo, with the product, the score, and the action. Clicking it opens the alert page with the evidence and the official source links. Nothing else is ever opened from a notification." },
  { id: '04-trace', lead: 0.8, tail: 1.2, say: "This is my favourite part. Every run has a full execution trace. You can see each call to the model, the tools it asked for, and the exact result it got back. Notice the message history grows each step: 2, 4, 6, 8, 10 messages. The model never acts on something it didn't see. Your API key never appears here; anything sensitive is redacted before it's stored." },
  { id: '05-loop-policy', lead: 0.8, tail: 0.8, say: "Under the hood it's a small agent loop with four tools. The model chooses the order, but it can't invent anything: the tools only return evidence the extension fetched itself. And the decision to notify is not the model's. A fixed policy checks the evidence: confirmed exploitation, or an urgent vendor patch, or a confirmed campaign, like SIM-swap fraud from the FBI. No CVSS needed for those. If evidence is missing, it goes to a review queue instead of your notifications." },
  { id: '06-settings-live', lead: 0.8, tail: 1.2, say: "To monitor real sources, switch to Live and add a key: Gemini, Claude, or OpenAI. Chrome asks for permission to reach that one provider, and only that one. The key is verified by listing the models, which is free, and a sensible default model is picked. It's stored encrypted on this device, and only the last four characters are ever shown again." },
  { id: '07-key', lead: 0.8, tail: 0.8, say: "Three things about your key. One, it's encrypted with AES-256 using a key that can't be exported from your browser profile; or, if you prefer, with a passphrase that's never stored. Two, it goes only to the provider's API, never to me, never to a sync server. Three, you pay the provider directly, so a check costs a fraction of a cent on a small model. Use a key with a spending limit." },
  { id: '08-live-check', lead: 0.8, tail: 1.2, say: "A live check reads fourteen official sources: CISA, NVD, FBI, FTC, SEC, Treasury, Apple, Chrome, Android, Microsoft, AWS, GitHub and NIST. The popup tells you which were healthy. On most days the honest result is \"no new verified critical alerts\", and the extension says exactly that. If a source was down, it says \"check incomplete\" instead of pretending everything is fine." },
  { id: '09-sources-limits', lead: 0.8, tail: 0.8, say: "It checks every four hours by default, with a test mode that fires every minute so you can verify the scheduler works. Privacy is simple: no account, no analytics, no server; advisory text goes to the AI provider you chose, and nothing else leaves your machine. And the limits: it runs only while Chrome is open, it covers the sources listed, and it's not antivirus. It tells you when an official source says to act." },
  { id: '10-outro', lead: 0.8, tail: 5, say: "Cyber Radar is open source under the MIT licence. The link is in the description, along with the install steps. If you try it, tell me which sources you'd add next." },
];

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const aiffSeconds = (f) => Number(execFileSync('afinfo', [f], { encoding: 'utf8' }).match(/estimated duration: ([\d.]+) sec/)[1]);
const durFile = path.join(NARR, 'durations.json');

if (MODE === 'narrate') {
  const durations = {};
  for (const s of SHOTS) {
    const f = path.join(NARR, `${s.id}.aiff`);
    execFileSync('say', ['-v', VOICE, '-r', '178', '-o', f, s.say]);
    durations[s.id] = aiffSeconds(f);
    console.log(s.id, durations[s.id].toFixed(1), 's');
  }
  fs.writeFileSync(durFile, JSON.stringify(durations, null, 2));
  console.log('total narration', Object.values(durations).reduce((a, b) => a + b, 0).toFixed(1), 's');
  process.exit(0);
}

if (MODE === 'assemble') {
  const durations = JSON.parse(fs.readFileSync(durFile, 'utf8'));
  const list = [];
  for (const s of SHOTS) {
    const video = path.join(RAW, `${s.id}.webm`), audio = path.join(NARR, `${s.id}.aiff`), clip = path.join(CLIPS, `${s.id}.mp4`);
    const total = (s.lead + durations[s.id] + s.tail).toFixed(2);
    // Video: normalise to 30 fps 1080p, freeze the last frame if the recording is shorter than the narration.
    // Audio: delay by `lead`, pad with silence, cut everything at `total`.
    execFileSync(FFMPEG, ['-y', '-loglevel', 'error', '-i', video, '-i', audio,
      '-filter_complex', `[0:v]fps=30,scale=1920:1080:force_original_aspect_ratio=decrease,pad=1920:1080:(ow-iw)/2:(oh-ih)/2,format=yuv420p,tpad=stop_mode=clone:stop_duration=60[v];[1:a]adelay=${Math.round(s.lead * 1000)}|${Math.round(s.lead * 1000)},apad,aformat=sample_rates=48000:channel_layouts=stereo[a]`,
      '-map', '[v]', '-map', '[a]', '-t', total, '-c:v', 'libx264', '-preset', 'medium', '-crf', '19', '-pix_fmt', 'yuv420p', '-c:a', 'aac', '-b:a', '160k', '-movflags', '+faststart', clip]);
    list.push(`file '${clip}'`);
    console.log('clip', s.id, total, 's');
  }
  const listFile = path.join(CLIPS, 'list.txt');
  fs.writeFileSync(listFile, list.join('\n'));
  fs.mkdirSync(path.join(ROOT, 'dist'), { recursive: true });
  const final = path.join(ROOT, 'dist', 'cyber-radar-demo-draft.mp4');
  execFileSync(FFMPEG, ['-y', '-loglevel', 'error', '-f', 'concat', '-safe', '0', '-i', listFile, '-c', 'copy', '-movflags', '+faststart', final]);
  console.log('final', final);
  process.exit(0);
}

// --- recording ------------------------------------------------------------------
const durations = fs.existsSync(durFile) ? JSON.parse(fs.readFileSync(durFile, 'utf8')) : Object.fromEntries(SHOTS.map((s) => [s.id, 20]));
fs.rmSync(PROFILE, { recursive: true, force: true });
const headless = process.env.HEADED ? false : true;
const context = await chromium.launchPersistentContext(PROFILE, {
  // New headless keeps 140 px of window UI out of the screencast, so a 1220 px viewport records exactly the top 1920x1080.
  channel: 'chromium', headless, bypassCSP: true, colorScheme: 'light', viewport: { width: 1920, height: MODE === 'record' && headless ? 1220 : 1080 }, deviceScaleFactor: 1,
  ...(MODE === 'record' ? { recordVideo: { dir: RAW, size: { width: 1920, height: 1080 } } } : {}),
  args: [`--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`, '--hide-scrollbars'],
});
let [sw] = context.serviceWorkers();
if (!sw) sw = await context.waitForEvent('serviceworker', { timeout: 15000 });
const EXT_ID = new URL(sw.url()).host;
const ext = (p) => `chrome-extension://${EXT_ID}/${p}`;
console.log('extension', EXT_ID, headless ? 'headless' : 'headed');
await sleep(1500);
// The install opens the welcome tab; keep its handle for shot 3, but don't record it on its own.
const welcomeTab = context.pages().find((p) => p.url().includes('options.html'));
if (welcomeTab) await welcomeTab.close();

const POPUP_CSS = 'html{background:#dfe5ee;min-height:1220px;display:grid;place-items:start center;padding-top:28px;box-sizing:border-box} body{zoom:1.4;border-radius:14px;box-shadow:0 14px 48px rgba(10,20,40,.28);overflow:hidden}';
const PAGE_CSS = 'body{zoom:1.35}';
const STAGE_CSS = '#stage{position:fixed;top:0;left:0;width:1920px;height:1080px;aspect-ratio:auto;border-radius:0;z-index:9999} body{overflow:hidden}';

async function slides(page, k) {
  await page.goto(KIT);
  // The kit remembers the Slides view per origin; switch only when it is still on the script view.
  await page.evaluate(() => { if (document.getElementById('slides').hidden) document.getElementById('modeSlides').click(); document.getElementById('stage').focus(); });
  await page.addStyleTag({ content: STAGE_CSS });
  await page.keyboard.press('Home');
  for (let i = 0; i < k; i++) await page.keyboard.press('ArrowRight');
  await page.waitForTimeout(400);
}
const next = (page) => page.keyboard.press('ArrowRight');

async function shot(s, fn) {
  const page = await context.newPage();
  const t0 = Date.now();
  const dur = durations[s.id];
  const want = (s.lead + dur + s.tail) * 1000;
  // at(x): wait until x seconds after the narration starts (lead is silent).
  const at = async (sec) => { const ms = t0 + (s.lead + sec) * 1000 - Date.now(); if (ms > 0) await sleep(ms); };
  const snap = (name) => (MODE === 'shots' ? page.screenshot({ path: path.join(SHOTS_DIR, `${s.id}${name ? `-${name}` : ''}.png`) }) : Promise.resolve());
  let failure = null;
  try {
    await fn(page, { at, dur, snap });
    const remaining = want - (Date.now() - t0);
    if (remaining > 0 && MODE === 'record') await sleep(remaining);
    await snap('');
  } catch (err) {
    failure = err;
  }
  const video = page.video();
  await page.close();
  if (video) { await video.saveAs(path.join(RAW, `${s.id}.webm`)); await video.delete(); }
  if (failure) throw failure;
  console.log('shot', s.id, ((Date.now() - t0) / 1000).toFixed(1), 's');
}

const S = Object.fromEntries(SHOTS.map((s) => [s.id, s]));
const api = (page, method, p, body) => page.evaluate(([method, p, body]) => chrome.runtime.sendMessage({ type: 'api', method, path: p, body }), [method, p, body ?? null]);

await shot(S['01-title'], async (page) => { await slides(page, 0); });
await shot(S['02-problem'], async (page) => { await slides(page, 1); });

await shot(S['03-demo-run'], async (page, { at, snap }) => {
  await page.goto(ext('options.html#welcome'));
  await page.addStyleTag({ content: PAGE_CSS });
  await snap('welcome');
  await at(3.5);
  await page.goto(ext('popup.html'));
  await page.addStyleTag({ content: POPUP_CSS });
  await page.waitForFunction(() => !document.getElementById('runNow').disabled, null, { timeout: 15000 });
  await snap('popup');
  await at(7.5);
  await page.click('#runNow');
  await page.waitForFunction(() => document.getElementById('runNow').textContent === 'Run check now' && !document.getElementById('runNow').disabled
    && !/started|progress/i.test(document.getElementById('result').textContent), null, { timeout: 90000 });
  await snap('result');
  await at(17.5);
  const { data } = await api(page, 'GET', '/api/alerts');
  const alert = data?.alerts?.[0];
  if (!alert) throw new Error('demo run produced no alert');
  await page.goto(ext(`alert.html?id=${encodeURIComponent(alert.id)}`));
  await page.addStyleTag({ content: PAGE_CSS });
  await snap('alert');
});

await shot(S['04-trace'], async (page, { at, snap }) => {
  await page.goto(ext('trace.html'));
  await page.addStyleTag({ content: PAGE_CSS });
  await page.waitForSelector('li.ev.llm_request', { timeout: 15000 });
  await snap('overview');
  await at(7);
  await page.evaluate(() => {
    const reqs = [...document.querySelectorAll('li.ev.llm_request')];
    const li = reqs[2] ?? reqs.at(-1);
    for (const d of li.querySelectorAll('details')) d.open = true;
    li.scrollIntoView({ block: 'start', behavior: 'smooth' });
  });
  await snap('request');
  await at(16);
  await page.evaluate(() => { const li = [...document.querySelectorAll('li.ev.llm_request')][2]; const pre = li?.querySelector('details details pre'); pre?.scrollIntoView({ block: 'center', behavior: 'smooth' }); });
  await at(24);
  await page.evaluate(() => {
    const results = [...document.querySelectorAll('li.ev.tool_result')];
    const li = results[1] ?? results[0];
    li.querySelector('details').open = true;
    li.scrollIntoView({ block: 'start', behavior: 'smooth' });
  });
  await snap('toolresult');
});

await shot(S['05-loop-policy'], async (page, { at, dur }) => { await slides(page, 2); await at(dur * 0.42); await next(page); });

await shot(S['06-settings-live'], async (page, { at, snap }) => {
  await page.goto(ext('options.html'));
  await page.addStyleTag({ content: PAGE_CSS });
  await page.waitForSelector('input[name=mode][value=live]');
  await at(3);
  await page.check('input[name=mode][value=live]');
  await snap('live');
  await at(8);
  await page.evaluate(() => document.getElementById('providers').scrollIntoView({ block: 'start', behavior: 'smooth' }));
  await snap('providers');
});

await shot(S['07-key'], async (page) => { await slides(page, 4); });

await shot(S['08-live-check'], async (page, { at, snap }) => {
  // No API key is entered in this automated draft, so the Live popup shows the setup prompt instead of a live result.
  await page.goto(ext('popup.html'));
  await page.addStyleTag({ content: POPUP_CSS });
  await page.waitForTimeout(800);
  await snap('popup-live');
  await at(12);
  await page.goto(ext('alert.html'));
  await page.addStyleTag({ content: PAGE_CSS });
  await snap('alerts');
  await at(22);
  await page.goto(ext('popup.html'));
  await page.addStyleTag({ content: POPUP_CSS });
});

await shot(S['09-sources-limits'], async (page, { at, dur }) => {
  await slides(page, 5);
  for (let k = 1; k < 4; k++) { await at((dur / 4) * k); await next(page); }
});
await shot(S['10-outro'], async (page) => { await slides(page, 9); });

// Leave the profile in Demo mode again.
try { const p = await context.newPage(); await p.goto(ext('options.html')); await p.check('input[name=mode][value=demo]'); await p.waitForTimeout(500); await p.close(); } catch { /* ignore */ }
await context.close();
console.log('done');

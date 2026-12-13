// Password / passphrase generation and strength estimation. Pure functions; no DOM.
const WORDS = ("acorn amber anchor apple arrow aspen atlas badge baker basil beach beacon berry birch bison blade blaze bloom bluff bolt bonus boxer brave breeze brick bridge brook brush cabin cactus cadet camel candle canoe canyon carbon cargo cedar chalk charm cherry chess cliff clover cobalt comet coral cosmic cotton crane crater creek crest crisp crown crystal cubic curve daisy dawn delta denim desert dingo dolphin dragon drift dune eagle echo elder ember emerald engine falcon fable fern ferry fiber field flame flint forest fossil fox frost galaxy garden garnet gecko ginger glacier glow granite grove harbor hazel heron hill honey horizon hunter indigo iris island ivory jade jaguar jasper jelly jungle kayak kernel kettle kiwi koala lagoon lantern laser lemon lilac linen lotus lunar maple marble meadow melon mesa meteor mint mist mocha moose mosaic nectar nickel nimbus noble nomad oasis ocean olive onyx opal orbit orchid otter oxide paddle panda pearl pebble pepper pilot pine planet plum polar pond poppy prairie prism pulse quartz quest quill rabbit radar rapid raven reef ridge river robin rocket rose ruby saddle saffron sage sailor salmon sand scout shadow sierra silver slate solar sonic spark sphinx spice spruce squid stone storm summit sunset swan tango teal temple thunder tiger timber topaz torch tulip tundra turtle valley velvet violet walnut willow winter wolf yarrow zebra zephyr zinc").split(" ");

function randInt(max) { // unbiased, via rejection sampling
  const limit = Math.floor(0x100000000 / max) * max;
  const buf = new Uint32Array(1);
  do { globalThis.crypto.getRandomValues(buf); } while (buf[0] >= limit);
  return buf[0] % max;
}
const pick = (s) => s[randInt(s.length)];
function shuffle(arr) { for (let i = arr.length - 1; i > 0; i--) { const j = randInt(i + 1); [arr[i], arr[j]] = [arr[j], arr[i]]; } return arr; }

export const DEFAULT_OPTIONS = { mode: "password", length: 20, upper: true, lower: true, digits: true, symbols: true, avoidAmbiguous: true, words: 6 };

export function generate(opts = {}) {
  const o = { ...DEFAULT_OPTIONS, ...opts };
  if (o.mode === "passphrase") {
    const n = Math.min(12, Math.max(3, o.words));
    const words = Array.from({ length: n }, () => pick(WORDS));
    const idx = randInt(n);
    words[idx] = words[idx][0].toUpperCase() + words[idx].slice(1);
    return words.join("-") + "-" + (10 + randInt(90));
  }
  const amb = o.avoidAmbiguous ? /[O0oIl1|]/g : null;
  const clean = (s) => (amb ? s.replace(amb, "") : s);
  const sets = [];
  if (o.upper) sets.push(clean("ABCDEFGHIJKLMNOPQRSTUVWXYZ"));
  if (o.lower) sets.push(clean("abcdefghijklmnopqrstuvwxyz"));
  if (o.digits) sets.push(clean("0123456789"));
  if (o.symbols) sets.push("!@#$%^&*()-_=+[]{};:,.?");
  if (!sets.length) sets.push(clean("abcdefghijklmnopqrstuvwxyz"));
  const length = Math.min(128, Math.max(Math.max(8, sets.length), o.length));
  const all = sets.join("");
  const out = sets.map(pick); // guarantee at least one of every chosen class
  while (out.length < length) out.push(pick(all));
  return shuffle(out).join("");
}

export function generatorEntropy(opts = {}) {
  const o = { ...DEFAULT_OPTIONS, ...opts };
  if (o.mode === "passphrase") return Math.round(o.words * Math.log2(WORDS.length) + Math.log2(90));
  let pool = 0;
  const amb = o.avoidAmbiguous;
  if (o.upper) pool += amb ? 24 : 26;
  if (o.lower) pool += amb ? 24 : 26;
  if (o.digits) pool += amb ? 8 : 10;
  if (o.symbols) pool += 23;
  return Math.round(o.length * Math.log2(Math.max(pool, 24)));
}

const COMMON = new Set(("password 123456 12345678 123456789 1234567890 qwerty abc123 111111 123123 admin letmein welcome monkey dragon iloveyou football baseball master sunshine princess login passw0rd starwars hello freedom whatever trustno1 shadow superman batman michael jordan ashley bailey mustang 000000 654321 qazwsx 1q2w3e4r zaq12wsx password1 password123 qwerty123 qwertyuiop asdfghjkl zxcvbnm 1qaz2wsx abcd1234 test1234 changeme secret").split(" "));
const WALKS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", "abcdefghijklmnopqrstuvwxyz"];

export const STRENGTH_LABELS = ["อ่อนมาก", "อ่อน", "พอใช้", "ดี", "แข็งแรง"];

/** Heuristic estimate: character-pool entropy minus penalties for predictable structure. */
export function strength(pw = "") {
  if (!pw) return { score: 0, bits: 0, label: "", hints: [] };
  const hints = [];
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/\d/.test(pw)) pool += 10;
  if (/[^A-Za-z0-9]/.test(pw)) pool += 32;
  if (/[^\x00-\x7f]/.test(pw)) pool += 60;
  let bits = pw.length * Math.log2(Math.max(pool, 2));
  const lower = pw.toLowerCase();
  const stripped = lower.replace(/[^a-z0-9]/g, "");
  if (COMMON.has(lower) || COMMON.has(stripped)) { bits = Math.min(bits, 10); hints.push("เป็นรหัสที่พบบ่อยมาก"); }
  const uniq = new Set(pw).size;
  if (uniq <= Math.max(2, pw.length / 4)) { bits *= 0.4; hints.push("ใช้ตัวอักษรซ้ำมากเกินไป"); }
  if (/(.)\1{2,}/.test(pw)) { bits -= 6; hints.push("มีตัวอักษรซ้ำติดกัน"); }
  for (const w of WALKS) {
    for (let i = 0; i + 4 <= w.length; i++) {
      const seg = w.slice(i, i + 4);
      if (lower.includes(seg) || lower.includes([...seg].reverse().join(""))) { bits -= 8; hints.push("มีลำดับแป้นพิมพ์/ตัวเลขที่เดาง่าย"); i = w.length; break; }
    }
  }
  if (/(19|20)\d\d/.test(pw)) { bits -= 5; hints.push("มีปีที่เดาง่าย"); }
  if (pw.length < 12) hints.push("ควรยาวอย่างน้อย 12 ตัวอักษร");
  bits = Math.max(0, bits);
  const score = bits < 28 ? 0 : bits < 40 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4;
  return { score, bits: Math.round(bits), label: STRENGTH_LABELS[score], hints: [...new Set(hints)] };
}

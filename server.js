const express = require("express");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;
const DATA_DIR = process.env.DATA_DIR || __dirname;
const DATA_FILE = path.join(DATA_DIR, "draw.json");
const names = ["강세희", "이상민", "이선진", "박지혜", "고건", "박성현", "정대선", "정세영"];

// 개인별 8자리 인증번호의 SHA-256 해시만 저장합니다.
const codeHashes = {"강세희": "db29a0abf695a67663035243140b6de29fc0ec6b17b8d208f15a823847a0a438", "이상민": "95e3e2d34dda0b3a7766568692509d45975937eadaa24b01a21328950b07d76e", "이선진": "cd69d66a25ab4d2f84b9e0df01a46fc1856ed27a4debca1671f71ad628cc6a79", "박지혜": "4b81b27055a3c1e142e5cc941606d856b15e7fbbd4fcabef1befd39e6169e8ff", "고건": "1fd552236f2daee791cddff5e2aae4d8c31a907f062610fd5b5270a0a6d72fd2", "박성현": "381cd980a845bcd792d51957714165fd8e3f09560b3640f6b2a6126f7e3bb096", "정대선": "8d58be0470cda950da5626e83e464656c4d6782588f41ed6d1966eb8299a546d", "정세영": "fc44242f2d48387ba09d3fef9c66b8016abe1451045ac950acb0c67e06ce8a21"};

app.use(express.json({ limit: "10kb" }));
app.use(express.static(path.join(__dirname, "public")));

const attempts = new Map();
function allowed(ip) {
  const now = Date.now();
  const item = attempts.get(ip);
  if (!item || now - item.start > 10 * 60 * 1000) {
    attempts.set(ip, { start: now, count: 1 });
    return true;
  }
  item.count += 1;
  return item.count <= 10;
}
function shuffle(items) {
  const a = [...items];
  for (let i = a.length - 1; i > 0; i--) {
    const j = crypto.randomInt(i + 1);
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}
function createDraw() {
  let shuffled;
  do { shuffled = shuffle(names); }
  while (shuffled.some((person, i) => person === names[i]));
  return Object.fromEntries(names.map((person, i) => [person, shuffled[i]]));
}
function loadOrCreateDraw() {
  if (!fs.existsSync(DATA_FILE)) {
    fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
    const draw = createDraw();
    try {
      fs.writeFileSync(DATA_FILE, JSON.stringify(draw), { flag: "wx", mode: 0o600 });
    } catch (e) {
      if (e.code !== "EEXIST") throw e;
    }
  }
  return JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
}
function constantTimeHexEqual(a, b) {
  const aa = Buffer.from(a, "hex");
  const bb = Buffer.from(b, "hex");
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}

app.post("/api/reveal", (req, res) => {
  res.set("Cache-Control", "no-store, no-cache, must-revalidate, private");
  res.set("Pragma", "no-cache");

  const ip = req.ip || req.socket.remoteAddress || "unknown";
  if (!allowed(ip)) {
    return res.status(429).json({ error: "시도 횟수가 많아요. 10분 후 다시 시도해 주세요." });
  }

  const name = typeof req.body.name === "string" ? req.body.name.trim() : "";
  const code = typeof req.body.code === "string" ? req.body.code.trim() : "";

  if (!names.includes(name) || !/^\d{8}$/.test(code)) {
    return res.status(401).json({ error: "이름 또는 인증번호를 확인해 주세요." });
  }

  const suppliedHash = crypto.createHash("sha256").update(code, "utf8").digest("hex");
  if (!constantTimeHexEqual(suppliedHash, codeHashes[name])) {
    return res.status(401).json({ error: "이름 또는 인증번호를 확인해 주세요." });
  }

  try {
    const draw = loadOrCreateDraw();
    return res.json({ name, target: draw[name] });
  } catch (err) {
    console.error("Draw storage error:", err);
    return res.status(500).json({ error: "결과를 불러오지 못했습니다. 관리자에게 문의해 주세요." });
  }
});

app.listen(PORT, () => console.log(`Manitto app listening on ${PORT}`));

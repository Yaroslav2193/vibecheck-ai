import crypto from "crypto";
import path from "path";
import { fileURLToPath } from "url";
import express from "express";
import cors from "cors";
import multer from "multer";
import { z } from "zod";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const {
  PORT = 3000,
  BOT_TOKEN,
  GEMINI_API_KEY,
  GEMINI_MODEL = "gemini-3.5-flash-lite",
  GEMINI_IMAGE_MODEL = "",
  FREE_SCANS_LIMIT = "3",
  PRO_STARS_PRICE = "49",
  SUPPORT_HANDLE = "@support",
  PUBLIC_BASE_URL = "",
} = process.env;

if (!BOT_TOKEN) {
  console.error("Missing BOT_TOKEN");
  process.exit(1);
}
if (!GEMINI_API_KEY) {
  console.error("Missing GEMINI_API_KEY");
  process.exit(1);
}

const app = express();
app.use(cors({ origin: true }));
app.use(express.json({ limit: "2mb" }));
app.use(express.static(path.join(__dirname, "public")));

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 8 * 1024 * 1024 },
});

const usersDb = new Map();
const processedPayments = new Set();
const starPhotoCache = new Map();

function getUserRecord(userId) {
  const key = String(userId);
  if (!usersDb.has(key)) {
    usersDb.set(key, {
      userId: key,
      freeScansUsed: 0,
      proUntil: 0,
      history: [],
    });
  }
  return usersDb.get(key);
}

function isProActive(user) {
  return Date.now() < Number(user.proUntil || 0);
}

function verifyTelegramInitData(initDataRaw, botToken, maxAgeSec = 86400) {
  if (!initDataRaw || typeof initDataRaw !== "string") {
    return { ok: false, reason: "empty_init_data" };
  }
  const params = new URLSearchParams(initDataRaw);
  const hash = params.get("hash");
  if (!hash) return { ok: false, reason: "missing_hash" };

  const authDate = Number(params.get("auth_date") || 0);
  const nowSec = Math.floor(Date.now() / 1000);
  if (!authDate || nowSec - authDate > maxAgeSec) {
    return { ok: false, reason: "expired_auth_date" };
  }

  params.delete("hash");
  const dataCheckString = Array.from(params.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}=${v}`)
    .join("\n");

  const secretKey = crypto
    .createHmac("sha256", "WebAppData")
    .update(botToken)
    .digest();

  const calculatedHash = crypto
    .createHmac("sha256", secretKey)
    .update(dataCheckString)
    .digest("hex");

  const hashBuf = Buffer.from(hash, "hex");
  const calcBuf = Buffer.from(calculatedHash, "hex");
  if (hashBuf.length !== calcBuf.length || !crypto.timingSafeEqual(hashBuf, calcBuf)) {
    return { ok: false, reason: "invalid_signature" };
  }

  let userObj = null;
  const userStr = params.get("user");
  if (userStr) {
    try {
      userObj = JSON.parse(userStr);
    } catch {
      return { ok: false, reason: "invalid_user_json" };
    }
  }
  if (!userObj?.id) return { ok: false, reason: "missing_user_id" };
  return { ok: true, user: userObj };
}

const AnalysisSchema = z.object({
  score: z.number().int().min(1).max(100),
  tier: z.string().min(2).max(40),
  next_tier: z.string().min(2).max(40),
  points_to_next_tier: z.number().int().min(0).max(100),
  observed_on_photo: z.array(z.string().min(4).max(180)).min(2).max(5),
  photo_quality_caveat: z.string().min(8).max(260),
  summary: z.string().min(15).max(320),
  star_comparison: z.object({
    reference_name: z.string().min(2).max(80),
    why_similar: z.string().min(12).max(240),
    key_difference: z.string().min(12).max(240),
  }),
  features_breakdown: z.object({
    jaw_and_lower_third: z.string().min(10).max(220),
    eyes_and_brows: z.string().min(10).max(220),
    midface_and_proportions: z.string().min(10).max(220),
  }),
  haircut_advice: z.string().min(12).max(240),
  outfit_advice: z.string().min(12).max(240),
  palette_hex: z.array(z.string().regex(/^#[0-9A-Fa-f]{6}$/)).min(3).max(5),
  top_priority_fix: z.string().min(10).max(200),
});

const responseJsonSchema = {
  type: "OBJECT",
  required: [
    "score",
    "tier",
    "next_tier",
    "points_to_next_tier",
    "observed_on_photo",
    "photo_quality_caveat",
    "summary",
    "star_comparison",
    "features_breakdown",
    "haircut_advice",
    "outfit_advice",
    "palette_hex",
    "top_priority_fix",
  ],
  properties: {
    score: { type: "INTEGER" },
    tier: { type: "STRING" },
    next_tier: { type: "STRING" },
    points_to_next_tier: { type: "INTEGER" },
    observed_on_photo: { type: "ARRAY", items: { type: "STRING" } },
    photo_quality_caveat: { type: "STRING" },
    summary: { type: "STRING" },
    star_comparison: {
      type: "OBJECT",
      required: ["reference_name", "why_similar", "key_difference"],
      properties: {
        reference_name: { type: "STRING" },
        why_similar: { type: "STRING" },
        key_difference: { type: "STRING" },
      },
    },
    features_breakdown: {
      type: "OBJECT",
      required: ["jaw_and_lower_third", "eyes_and_brows", "midface_and_proportions"],
      properties: {
        jaw_and_lower_third: { type: "STRING" },
        eyes_and_brows: { type: "STRING" },
        midface_and_proportions: { type: "STRING" },
      },
    },
    haircut_advice: { type: "STRING" },
    outfit_advice: { type: "STRING" },
    palette_hex: { type: "ARRAY", items: { type: "STRING" } },
    top_priority_fix: { type: "STRING" },
  },
};

async function analyzePhotoWithGemini({ buffer, mimeType, gender, previousNotes }) {
  const systemInstruction = `
Ты — строгий, живой и объективный аналитик внешности, пропорций, вайба и стиля для приложения VibeCheck AI.
Пиши на русском языке, конкретно, без канцеляризмов и без пустых штампов.

КАЛИБРОВКА ОЦЕНКИ (1–100):
- Не сваливайся автоматически в серую середину вроде 50–55, если кадр или типаж явно выше или ниже среднего. Опирайся на реальные детали фото, контрастность, ухоженность, подачу и пропорции.
- 1–29 (Sub-3 / Sub-tier): выраженные отклонения, плохое качество кадра/освещения или сильные диспропорции.
- 30–44 (LTN / Low-tier): заметные оговорки по чертам, уходу, стилю или качеству снимка.
- 45–59 (MTN / Mid / MTB): рабочий средний уровень без резких провалов и без ярких пиковых козырей.
- 60–74 (HTN / High-tier / HTB): уверенный уровень выше среднего — выразительные черты, удачный кадр или сильный образ.
- 75–89 (Chadlite / Stacylite): высокий уровень с чёткой структурой, стилем и харизмой, но с мелкими нюансами до максимума.
- 90–100 (Chad / Gigachad / Stacy): редкий топ по сочетанию данных, кадра и подачи.
- points_to_next_tier должен честно отражать разницу до границы следующего тира.

ПРАВИЛА РАЗБОРА:
1. Запрещены шаблонные фразы вроде «сильная база, нужно поправить стрижку и крой» без привязки к конкретному кадру.
2. В observed_on_photo дай 2–4 конкретные детали именно с этого фото: ракурс, свет, волосы, одежда, фон или качество снимка.
3. В photo_quality_caveat честно объясни, как свет, ракурс, дистанция или качество фото влияют на точность разбора.
4. В star_comparison выбери узнаваемую личность (актёра, музыканта, модель, спортсмена), чей типаж и черты/вайб ближе к человеку на фото, укажи why_similar и key_difference.
5. Учитывай предыдущие заметки пользователя, чтобы не повторять одно и то же.
6. Не ставь медицинских диагнозов.
`.trim();

  const userPrompt = [
    `Ветка шкалы / пол: ${gender || "auto"}`,
    previousNotes?.length
      ? `Предыдущие заметки (не повторяй слово в слово): ${previousNotes.slice(-3).join(" | ")}`
      : "Предыдущих заметок нет.",
    "Проанализируй фото и верни строго валидный JSON по схеме.",
  ].join("\n");

  const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(
    GEMINI_MODEL
  )}:generateContent?key=${encodeURIComponent(GEMINI_API_KEY)}`;

  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      systemInstruction: { parts: [{ text: systemInstruction }] },
      contents: [
        {
          role: "user",
          parts: [
            { inlineData: { mimeType, data: buffer.toString("base64") } },
            { text: userPrompt },
          ],
        },
      ],
      generationConfig: {
        temperature: 0.85,
        responseMimeType: "application/json",
        responseSchema: responseJsonSchema,
      },
    }),
  });

  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Gemini API error (${res.status}): ${errText}`);
  }

  const data = await res.json();
  const rawText = data?.candidates?.[0]?.content?.parts?.[0]?.text;
  if (!rawText) throw new Error("Empty response from Gemini");
  return AnalysisSchema.parse(JSON.parse(rawText));
}

async function fetchStarImageUrl(name) {
  const cleanName = String(name || "").trim();
  if (!cleanName) return null;
  const key = cleanName.toLowerCase();
  if (starPhotoCache.has(key)) return starPhotoCache.get(key);

  try {
    const searchUrl = `https://commons.wikimedia.org/w/api.php?action=query&generator=search&gsrsearch=${encodeURIComponent(
      cleanName
    )}&gsrnamespace=6&gsrlimit=6&prop=imageinfo&iiprop=url|mime&iiurlwidth=500&format=json&origin=*`;
    const res = await fetch(searchUrl, {
      headers: { "User-Agent": "VibeCheckAI/1.0 (Telegram Mini App)" },
    });
    if (!res.ok) return null;
    const data = await res.json();
    const pages = Object.values(data?.query?.pages || {});
    for (const p of pages) {
      const info = p?.imageinfo?.[0];
      const mime = info?.mime || "";
      const thumb = info?.thumburl || info?.url || "";
      if (thumb && mime.startsWith("image/") && !mime.includes("svg")) {
        starPhotoCache.set(key, thumb);
        return thumb;
      }
    }
  } catch (err) {
    console.warn("Star photo lookup failed:", err?.message || err);
  }
  starPhotoCache.set(key, null);
  return null;
}

async function generateAfterImage({ buffer, mimeType, haircutAdvice, outfitAdvice, paletteHex }) {
  const targetModel = (GEMINI_IMAGE_MODEL || GEMINI_MODEL).trim();
  const paletteStr =
    Array.isArray(paletteHex) && paletteHex.length ? paletteHex.join(", ") : "гармоничная палитра";
  const prompt = `Create an upgraded realistic portrait ("AFTER" look) based on the person in the attached photo while preserving facial identity and features.
Apply these styling improvements:
- Haircut & grooming: ${haircutAdvice || "clean tailored haircut"}
- Outfit & style: ${outfitAdvice || "well-fitted modern outfit"}
- Color palette: ${paletteStr}
- Lighting & quality: clean natural daylight, sharp focus, authentic skin texture, natural camera perspective.`;

  const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(
    targetModel
  )}:generateContent?key=${encodeURIComponent(GEMINI_API_KEY)}`;

  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      contents: [
        {
          role: "user",
          parts: [
            { inlineData: { mimeType, data: buffer.toString("base64") } },
            { text: prompt },
          ],
        },
      ],
      generationConfig: {
        temperature: 0.7,
        responseModalities: ["IMAGE", "TEXT"],
      },
    }),
  });

  if (!res.ok) {
    const errBody = await res.text().catch(() => "");
    console.warn(`Upgrade image error (${res.status}) on ${targetModel}:`, errBody.slice(0, 500));
    return null;
  }

  const data = await res.json();
  const parts = data?.candidates?.[0]?.content?.parts || [];
  for (const part of parts) {
    if (part?.inlineData?.data) {
      const outMime = part.inlineData.mimeType || "image/png";
      return `data:${outMime};base64,${part.inlineData.data}`;
    }
  }
  console.warn(`Upgrade image returned no inline image on ${targetModel}`);
  return null;
}

async function callTelegramApi(method, body) {
  const url = `https://api.telegram.org/bot${BOT_TOKEN}/${method}`;
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const json = await res.json();
  if (!json.ok) throw new Error(`Telegram API ${method} failed: ${JSON.stringify(json)}`);
  return json.result;
}

app.get("/api/star-photo", async (req, res) => {
  const name = String(req.query?.name || "").trim();
  if (!name) return res.status(400).json({ error: "Missing name" });
  const imageUrl = await fetchStarImageUrl(name);
  return res.json({ name, imageUrl });
});

app.post("/api/upgrade", upload.single("photo"), async (req, res) => {
  try {
    const initData = req.header("x-telegram-init-data") || req.body?.initData || "";
    const auth = verifyTelegramInitData(initData, BOT_TOKEN);
    if (!auth.ok) return res.status(401).json({ error: "Unauthorized", reason: auth.reason });
    if (!req.file) return res.status(400).json({ error: "Photo file is required" });

    const allowedMimes = ["image/jpeg", "image/png", "image/webp"];
    if (!allowedMimes.includes(req.file.mimetype)) {
      return res.status(400).json({ error: "Unsupported format. Use JPEG, PNG or WEBP." });
    }

    let paletteHex = [];
    try {
      paletteHex = JSON.parse(req.body?.paletteHex || "[]");
    } catch {
      paletteHex = [];
    }

    const afterDataUrl = await generateAfterImage({
      buffer: req.file.buffer,
      mimeType: req.file.mimetype,
      haircutAdvice: String(req.body?.haircutAdvice || ""),
      outfitAdvice: String(req.body?.outfitAdvice || ""),
      paletteHex,
    });

    if (!afterDataUrl) {
      return res.status(200).json({
        ok: false,
        imageUrl: null,
        message:
          "Модель на текущем тарифе не вернула готовый рендер «После», но рекомендации по стрижке, посадке одежды и свету готовы ниже.",
      });
    }

    return res.json({ ok: true, imageUrl: afterDataUrl });
  } catch (err) {
    console.error("Upgrade error:", err);
    return res.status(500).json({
      error: "UPGRADE_FAILED",
      message: "Не удалось сгенерировать вариант «После».",
    });
  }
});

app.get("/api/me", (req, res) => {
  const initData = req.header("x-telegram-init-data") || "";
  const auth = verifyTelegramInitData(initData, BOT_TOKEN);
  if (!auth.ok) return res.status(401).json({ error: "Unauthorized", reason: auth.reason });

  const user = getUserRecord(auth.user.id);
  const limit = Number(FREE_SCANS_LIMIT) || 3;
  const pro = isProActive(user);

  return res.json({
    userId: user.userId,
    isPro: pro,
    proUntil: user.proUntil,
    freeScansUsed: user.freeScansUsed,
    freeScansRemaining: pro ? 999 : Math.max(0, limit - user.freeScansUsed),
    starsPrice: Number(PRO_STARS_PRICE) || 49,
  });
});

app.post("/api/analyze", upload.single("photo"), async (req, res) => {
  try {
    const initData = req.header("x-telegram-init-data") || req.body?.initData || "";
    const auth = verifyTelegramInitData(initData, BOT_TOKEN);
    if (!auth.ok) return res.status(401).json({ error: "Unauthorized", reason: auth.reason });
    if (!req.file) return res.status(400).json({ error: "Photo file is required" });

    const allowedMimes = ["image/jpeg", "image/png", "image/webp"];
    if (!allowedMimes.includes(req.file.mimetype)) {
      return res.status(400).json({ error: "Unsupported format. Use JPEG, PNG or WEBP." });
    }

    const user = getUserRecord(auth.user.id);
    const limit = Number(FREE_SCANS_LIMIT) || 3;
    const pro = isProActive(user);

    if (!pro && user.freeScansUsed >= limit) {
      return res.status(402).json({
        error: "FREE_LIMIT_REACHED",
        message: "Бесплатные проверки закончились. Открой PRO за Telegram Stars.",
        starsPrice: Number(PRO_STARS_PRICE) || 49,
      });
    }

    const gender = String(req.body?.gender || "auto");
    const previousNotes = user.history.map((h) => h.top_priority_fix).filter(Boolean);

    const analysis = await analyzePhotoWithGemini({
      buffer: req.file.buffer,
      mimeType: req.file.mimetype,
      gender,
      previousNotes,
    });

    const starImageUrl = await fetchStarImageUrl(analysis.star_comparison?.reference_name);

    if (!pro) user.freeScansUsed += 1;
    user.history.push({
      at: Date.now(),
      score: analysis.score,
      tier: analysis.tier,
      top_priority_fix: analysis.top_priority_fix,
    });

    return res.json({
      analysis,
      starImageUrl,
      meta: {
        isPro: pro || isProActive(user),
        freeScansRemaining: isProActive(user) ? 999 : Math.max(0, limit - user.freeScansUsed),
      },
    });
  } catch (err) {
    console.error("Analyze error:", err);
    return res.status(500).json({ error: "ANALYSIS_FAILED", message: "Ошибка анализа фото." });
  }
});

app.post("/api/create-stars-invoice", async (req, res) => {
  try {
    const initData = req.header("x-telegram-init-data") || req.body?.initData || "";
    const auth = verifyTelegramInitData(initData, BOT_TOKEN);
    if (!auth.ok) return res.status(401).json({ error: "Unauthorized", reason: auth.reason });

    const starsAmount = Number(PRO_STARS_PRICE) || 49;
    const invoiceLink = await callTelegramApi("createInvoiceLink", {
      title: "VibeCheck AI PRO (30 дней)",
      description: "Безлимитные разборы фото, разбор черт и сравнение со звёздами на 30 дней.",
      payload: JSON.stringify({ uid: String(auth.user.id), plan: "pro_30d", ts: Date.now() }),
      provider_token: "",
      currency: "XTR",
      prices: [{ label: "PRO на 30 дней", amount: starsAmount }],
      subscription_period: 2592000,
    });

    return res.json({ invoiceLink, starsAmount });
  } catch (err) {
    console.error("Invoice error:", err);
    return res.status(500).json({ error: "INVOICE_FAILED" });
  }
});

app.post("/telegram/webhook", async (req, res) => {
  const update = req.body || {};
  res.status(200).json({ ok: true });

  try {
    if (update.pre_checkout_query) {
      await callTelegramApi("answerPreCheckoutQuery", {
        pre_checkout_query_id: update.pre_checkout_query.id,
        ok: true,
      });
      return;
    }

    const msg = update.message;
    if (!msg) return;

    const chatId = msg.chat?.id;
    const fromId = msg.from?.id;

    if (msg.successful_payment) {
      const chargeId = msg.successful_payment.telegram_payment_charge_id;
      if (chargeId && processedPayments.has(chargeId)) return;
      if (chargeId) processedPayments.add(chargeId);

      const user = getUserRecord(fromId || chatId);
      const thirtyDaysMs = 30 * 24 * 60 * 60 * 1000;
      user.proUntil = Math.max(Date.now(), Number(user.proUntil || 0)) + thirtyDaysMs;

      await callTelegramApi("sendMessage", {
        chat_id: chatId,
        text: "Оплата звёздами прошла! VibeCheck AI PRO активирован на 30 дней.",
      });
      return;
    }

    const text = (msg.text || "").trim();
    if (!text) return;

    if (text.startsWith("/start")) {
      const miniAppUrl = PUBLIC_BASE_URL ? `${PUBLIC_BASE_URL.replace(/\/$/, "")}/` : "";
      const replyMarkup = miniAppUrl
        ? {
            inline_keyboard: [
              [{ text: "Открыть VibeCheck AI", web_app: { url: miniAppUrl } }],
            ],
          }
        : undefined;

      await callTelegramApi("sendMessage", {
        chat_id: chatId,
        text: "Загрузи фото в мини-приложении: разбор по PSL-шкале, сравнение со звёздами, причёска и стиль.",
        ...(replyMarkup ? { reply_markup: replyMarkup } : {}),
      });
    } else if (text.startsWith("/paysupport")) {
      await callTelegramApi("sendMessage", {
        chat_id: chatId,
        text: `Вопросы по оплате Telegram Stars: ${SUPPORT_HANDLE}`,
      });
    } else if (text.startsWith("/support")) {
      await callTelegramApi("sendMessage", {
        chat_id: chatId,
        text: `Поддержка VibeCheck AI: ${SUPPORT_HANDLE}`,
      });
    } else if (text.startsWith("/terms")) {
      await callTelegramApi("sendMessage", {
        chat_id: chatId,
        text: "Условия сервиса: разбор носит информационно-развлекательный характер, точность зависит от света, ракурса и качества фото.",
      });
    }
  } catch (err) {
    console.error("Webhook error:", err);
  }
});

app.listen(PORT, () => {
  console.log(`VibeCheck AI running on port ${PORT}`);
});

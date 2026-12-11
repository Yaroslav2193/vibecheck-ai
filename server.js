import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import express from "express";
import pg from "pg";
import { GoogleGenAI, Type } from "@google/genai";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const {
  PORT = 10000,
  BOT_TOKEN,
  GEMINI_API_KEY,
  DATABASE_URL,
  GEMINI_TEXT_MODEL = "gemini-2.5-flash",
  GEMINI_IMAGE_MODEL = "gemini-2.5-flash-image",
  PUBLIC_BASE_URL = "",
  PRO_PRICE_STARS = "49",
  PRO_DAYS = "30",
  ADMIN_PRO_USER_IDS = "",
} = process.env;

if (!BOT_TOKEN) {
  console.error("Missing BOT_TOKEN");
  process.exit(1);
}

if (!GEMINI_API_KEY) {
  console.error("Missing GEMINI_API_KEY");
  process.exit(1);
}

if (!DATABASE_URL) {
  console.error("Missing DATABASE_URL");
  process.exit(1);
}

const { Pool } = pg;
const isInternalRenderDb =
  DATABASE_URL.includes(".internal") || !DATABASE_URL.includes(".");

const pool = new Pool({
  connectionString: DATABASE_URL,
  ...(isInternalRenderDb ? {} : { ssl: { rejectUnauthorized: false } }),
});

const ai = new GoogleGenAI({ apiKey: GEMINI_API_KEY });
const app = express();

app.use(express.json({ limit: "15mb" }));
app.use(express.static(path.join(__dirname, "public")));

const FREE_SCANS_LIMIT = 3;

const adminProIds = new Set(
  String(ADMIN_PRO_USER_IDS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
);

function isAdminProUser(userId) {
  return adminProIds.has(String(userId));
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isRetryableGeminiError(err) {
  const msg = String(err?.message || "");
  return (
    err?.status === 503 ||
    err?.code === 503 ||
    msg.includes("503") ||
    msg.includes("UNAVAILABLE") ||
    msg.includes("high demand") ||
    msg.includes("429") ||
    msg.includes("RESOURCE_EXHAUSTED")
  );
}

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS vibecheck_users (
      user_id TEXT PRIMARY KEY,
      free_scans_used INTEGER NOT NULL DEFAULT 0,
      pro_until BIGINT NOT NULL DEFAULT 0,
      history JSONB NOT NULL DEFAULT '[]'::jsonb,
      updated_at BIGINT NOT NULL DEFAULT 0
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS vibecheck_payments (
      charge_id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      created_at BIGINT NOT NULL
    );
  `);
}

async function getUser(userId) {
  const id = String(userId);
  await pool.query(
    `
    INSERT INTO vibecheck_users (user_id, free_scans_used, pro_until, history, updated_at)
    VALUES ($1, 0, 0, '[]'::jsonb, $2)
    ON CONFLICT (user_id) DO NOTHING
    `,
    [id, Date.now()]
  );

  const { rows } = await pool.query(
    `SELECT user_id, free_scans_used, pro_until, history FROM vibecheck_users WHERE user_id = $1`,
    [id]
  );

  const row = rows[0];
  return {
    userId: row.user_id,
    freeScansUsed: Number(row.free_scans_used || 0),
    proUntil: Number(row.pro_until || 0),
    history: Array.isArray(row.history) ? row.history : [],
  };
}

async function saveUser(user) {
  await pool.query(
    `
    UPDATE vibecheck_users
    SET free_scans_used = $2,
        pro_until = $3,
        history = $4::jsonb,
        updated_at = $5
    WHERE user_id = $1
    `,
    [
      String(user.userId),
      Number(user.freeScansUsed || 0),
      Number(user.proUntil || 0),
      JSON.stringify((user.history || []).slice(-20)),
      Date.now(),
    ]
  );
}

async function claimPaymentCharge(chargeId, userId) {
  if (!chargeId) return true;
  const { rowCount } = await pool.query(
    `
    INSERT INTO vibecheck_payments (charge_id, user_id, created_at)
    VALUES ($1, $2, $3)
    ON CONFLICT (charge_id) DO NOTHING
    `,
    [String(chargeId), String(userId), Date.now()]
  );
  return rowCount > 0;
}

function isPro(user) {
  if (isAdminProUser(user.userId)) return true;
  return Number(user.proUntil || 0) > Date.now();
}

function getCleanBaseUrl() {
  return String(PUBLIC_BASE_URL || "")
    .replace(/[\[\]()\s"'<>]+/g, "")
    .replace(/\/+$/, "");
}

function getDeterministicSeed(base64) {
  const digest = crypto.createHash("sha256").update(base64).digest();
  return digest.readUInt32BE(0) % 2147483647;
}

function verifyTelegramInitData(initData, botToken) {
  if (!initData || typeof initData !== "string") {
    return null;
  }

  const params = new URLSearchParams(initData);
  const hash = params.get("hash");
  if (!hash) {
    return null;
  }

  const authDate = Number(params.get("auth_date") || 0);
  const nowSec = Math.floor(Date.now() / 1000);
  if (!authDate || Math.abs(nowSec - authDate) > 86400) {
    return null;
  }

  params.delete("hash");
  const dataCheckString = Array.from(params.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([key, value]) => `${key}=${value}`)
    .join("\n");

  const secretKey = crypto
    .createHmac("sha256", "WebAppData")
    .update(botToken)
    .digest();

  const computedHash = crypto
    .createHmac("sha256", secretKey)
    .update(dataCheckString)
    .digest("hex");

  const hashBuf = Buffer.from(hash, "hex");
  const computedBuf = Buffer.from(computedHash, "hex");
  if (
    hashBuf.length !== computedBuf.length ||
    !crypto.timingSafeEqual(hashBuf, computedBuf)
  ) {
    return null;
  }

  const userRaw = params.get("user");
  if (!userRaw) {
    return null;
  }

  try {
    return JSON.parse(userRaw);
  } catch {
    return null;
  }
}

function parseDataUrl(dataUrl) {
  const match =
    /^data:(image\/(?:jpeg|jpg|png|webp));base64,([A-Za-z0-9+/=]+)$/.exec(
      dataUrl || ""
    );
  if (!match) {
    return null;
  }
  return {
    mimeType: match[1] === "image/jpg" ? "image/jpeg" : match[1],
    base64: match[2],
  };
}

function getPslTierByScore(score) {
  if (score <= 15) return { tier: "Sub-tier", level: "1 / 8" };
  if (score <= 30) return { tier: "LTN / LTB", level: "2 / 8" };
  if (score <= 45) return { tier: "Low MTN / MTB", level: "3 / 8" };
  if (score <= 60) return { tier: "MTN / MTB (Normie)", level: "4 / 8" };
  if (score <= 74) return { tier: "HTN / HTB", level: "5 / 8" };
  if (score <= 86) return { tier: "Chadlite / Stacy-lite", level: "6 / 8" };
  if (score <= 94) return { tier: "Chad / Stacy", level: "7 / 8" };
  return { tier: "Gigachad / Gigastacy", level: "8 / 8" };
}

async function callTelegramApi(method, payload) {
  const res = await fetch(`https://api.telegram.org/bot${BOT_TOKEN}/${method}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = await res.json();
  if (!data.ok) {
    throw new Error(`Telegram API ${method} failed: ${JSON.stringify(data)}`);
  }
  return data.result;
}

const analysisSchema = {
  type: Type.OBJECT,
  properties: {
    hasFace: { type: Type.BOOLEAN },
    refusalReason: { type: Type.STRING },
    overallScore: { type: Type.INTEGER },
    potentialScore: { type: Type.INTEGER },
    pslTier: { type: Type.STRING },
    pslLevel: { type: Type.STRING },
    archetypeTitle: { type: Type.STRING },
    archetypeTagline: { type: Type.STRING },
    facialHarmonySummary: { type: Type.STRING },
    flaws: {
      type: Type.ARRAY,
      items: { type: Type.STRING },
    },
    strengths: {
      type: Type.ARRAY,
      items: { type: Type.STRING },
    },
    quickWins: {
      type: Type.ARRAY,
      items: { type: Type.STRING },
    },
    metrics: {
      type: Type.ARRAY,
      items: {
        type: Type.OBJECT,
        properties: {
          name: { type: Type.STRING },
          score: { type: Type.INTEGER },
          note: { type: Type.STRING },
        },
        required: ["name", "score", "note"],
      },
    },
    hairstyle: {
      type: Type.OBJECT,
      properties: {
        faceShape: { type: Type.STRING },
        recommendedCut: { type: Type.STRING },
        stylingTip: { type: Type.STRING },
        avoid: { type: Type.STRING },
      },
      required: ["faceShape", "recommendedCut", "stylingTip", "avoid"],
    },
    grooming: {
      type: Type.OBJECT,
      properties: {
        browsAndEyes: { type: Type.STRING },
        skinAndJawline: { type: Type.STRING },
        facialHairOrMakeup: { type: Type.STRING },
      },
      required: ["browsAndEyes", "skinAndJawline", "facialHairOrMakeup"],
    },
    wardrobe: {
      type: Type.OBJECT,
      properties: {
        styleDirection: { type: Type.STRING },
        bestColors: {
          type: Type.ARRAY,
          items: { type: Type.STRING },
        },
        keyPieces: {
          type: Type.ARRAY,
          items: { type: Type.STRING },
        },
        accessories: { type: Type.STRING },
      },
      required: ["styleDirection", "bestColors", "keyPieces", "accessories"],
    },
    nutritionPlan: {
      type: Type.OBJECT,
      properties: {
        dailyCalories: { type: Type.STRING },
        macros: { type: Type.STRING },
        hydrationAndSkinDiet: { type: Type.STRING },
        sampleDayMeals: {
          type: Type.ARRAY,
          items: { type: Type.STRING },
        },
      },
      required: [
        "dailyCalories",
        "macros",
        "hydrationAndSkinDiet",
        "sampleDayMeals",
      ],
    },
    workoutPlan: {
      type: Type.OBJECT,
      properties: {
        weeklySplit: { type: Type.STRING },
        keyExercises: {
          type: Type.ARRAY,
          items: { type: Type.STRING },
        },
        postureAndCardio: { type: Type.STRING },
      },
      required: ["weeklySplit", "keyExercises", "postureAndCardio"],
    },
    celebrities: {
      type: Type.ARRAY,
      items: {
        type: Type.OBJECT,
        properties: {
          name: { type: Type.STRING },
          similarity: { type: Type.INTEGER },
          sharedTraits: { type: Type.STRING },
        },
        required: ["name", "similarity", "sharedTraits"],
      },
    },
    afterPreviewPrompt: { type: Type.STRING },
  },
  required: [
    "hasFace",
    "refusalReason",
    "overallScore",
    "potentialScore",
    "pslTier",
    "pslLevel",
    "archetypeTitle",
    "archetypeTagline",
    "facialHarmonySummary",
    "flaws",
    "strengths",
    "quickWins",
    "metrics",
    "hairstyle",
    "grooming",
    "wardrobe",
    "nutritionPlan",
    "workoutPlan",
    "celebrities",
    "afterPreviewPrompt",
  ],
};

async function runGeminiTextRequest(modelName, contents, useSeed) {
  return ai.models.generateContent({
    model: modelName,
    contents,
    config: {
      systemInstruction:
        "Ты строгий, прямой и последовательный эксперт по эстетике лица (PSL-шкала), уходу за кожей, стилю, питанию и тренировкам. ПИШИ СТРОГО НА РУССКОМ ЯЗЫКЕ — ни одного предложения на английском в текстовых полях (кроме названий PSL-рангов и короткого промпта afterPreviewPrompt на английском). Разбираешь именно внешность и состояние кожи (прыщи, акне, постакне, сухость, шелушение, поры, круги под глазами, овал лица, пропорции), а не качество камеры. Если на фото нет чёткого человеческого лица — верни hasFace=false и укажи причину в refusalReason на русском.",
      responseMimeType: "application/json",
      responseSchema: analysisSchema,
      temperature: 0.1,
      ...(useSeed
        ? { seed: getDeterministicSeed(contents[0].inlineData.data) }
        : {}),
    },
  });
}

async function analyzeFaceWithGemini({ base64, mimeType, bodyStats }) {
  const heightCm = bodyStats?.heightCm ? `${bodyStats.heightCm} см` : "не указан";
  const weightKg = bodyStats?.weightKg ? `${bodyStats.weightKg} кг` : "не указан";
  const ageYears = bodyStats?.ageYears ? `${bodyStats.ageYears} лет` : "не указан";

  const contents = [
    {
      inlineData: {
        mimeType,
        data: base64,
      },
    },
    {
      text: [
        "Проведи жёсткий, подробный PSL-разбор ВНЕШНОСТИ человека на фото (а не качества съёмки, камеры или освещения) и составь персональный план питания и тренировок.",
        `Данные пользователя: рост — ${heightCm}, вес — ${weightKg}, возраст — ${ageYears}.`,
        "ВАЖНО ПО ЯЗЫКУ: ВСЕ текстовые поля (archetypeTitle, archetypeTagline, facialHarmonySummary, flaws, strengths, quickWins, metrics, hairstyle, grooming, wardrobe, nutritionPlan, workoutPlan, celebrities) ОБЯЗАТЕЛЬНО пиши на хорошем русском языке, без английских фраз!",
        "КРИТИЧЕСКОЕ ПРАВИЛО ПО МИНУСАМ (flaws): НЕ пиши про освещение, зерно, размытие или камеру — оценивай ТОЛЬКО внешность и состояние кожи/черт (прыщи, высыпания, акне, постакне, сухость, шелушение, жирный блеск, поры, отёки/круги под глазами, челюсть, подбородок, пропорции).",
        "ПИТАНИЕ И ТРЕНИРОВКИ (nutritionPlan, workoutPlan): рассчитай ориентировочную норму калорий и БЖУ, пример меню на день с учётом состояния кожи и параметров (рост, вес, возраст), а также недельный план тренировок и осанки.",
        "ПРАВИЛО ПОСЛЕДОВАТЕЛЬНОСТИ: опирайся на чёткие анатомические признаки (глаза, скулы, челюсть, подбородок, кожа), чтобы при повторном анализе того же фото оценки, минусы и 3 знаменитости оставались согласованными.",
        "ШКАЛА PSL (1-100): 1-15 Sub-tier (1/8) | 16-30 LTN/LTB (2/8) | 31-45 Low MTN/MTB (3/8) | 46-60 MTN/MTB (4/8) | 61-74 HTN/HTB (5/8) | 75-86 Chadlite/Stacy-lite (6/8) | 87-94 Chad/Stacy (7/8) | 95-100 Gigachad/Gigastacy (8/8).",
        "Поле afterPreviewPrompt напиши кратко на английском для генерации реалистичного образа 'после' с чистой кожей, ухоженными волосами и лучшей формой при сохранении черт лица.",
      ].join("\n"),
    },
  ];

  const primaryModel = GEMINI_TEXT_MODEL || "gemini-2.5-flash";
  const modelsToTry = Array.from(
    new Set([primaryModel, "gemini-2.5-flash", "gemini-3.5-flash-lite"])
  );

  let lastError = null;

  for (const modelName of modelsToTry) {
    const maxAttempts = 3;
    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      try {
        const response = await runGeminiTextRequest(
          modelName,
          contents,
          attempt === 1
        );
        const parsed = JSON.parse(response.text);
        const clampedScore = Math.max(
          1,
          Math.min(100, Number(parsed.overallScore || 50))
        );
        const clampedPotential = Math.max(
          clampedScore,
          Math.min(100, Number(parsed.potentialScore || clampedScore + 8))
        );
        const tierInfo = getPslTierByScore(clampedScore);

        return {
          ...parsed,
          overallScore: clampedScore,
          potentialScore: clampedPotential,
          pslTier: tierInfo.tier,
          pslLevel: tierInfo.level,
        };
      } catch (err) {
        lastError = err;
        console.warn(
          `Gemini attempt ${attempt}/${maxAttempts} on ${modelName} failed:`,
          err.message
        );
        if (isRetryableGeminiError(err) && attempt < maxAttempts) {
          await sleep(1200 * attempt);
          continue;
        }
        break;
      }
    }
  }

  throw new Error(
    lastError?.message || "Сервис Gemini временно перегружен, попробуй ещё раз."
  );
}

function buildFreeAnalysisTeaser(analysis) {
  return {
    hasFace: true,
    refusalReason: "",
    overallScore: analysis.overallScore,
    potentialScore: analysis.potentialScore,
    pslTier: analysis.pslTier,
    pslLevel: analysis.pslLevel,
    archetypeTitle: analysis.archetypeTitle,
    archetypeTagline: analysis.archetypeTagline,
    facialHarmonySummary: analysis.facialHarmonySummary,
    flaws: (analysis.flaws || []).slice(0, 3),
    strengths: (analysis.strengths || []).slice(0, 2),
    quickWins: [],
    metrics: [],
    hairstyle: null,
    grooming: null,
    wardrobe: null,
    nutritionPlan: null,
    workoutPlan: null,
    celebrities: [],
    afterPreviewPrompt: "",
    isLockedFullReport: true,
  };
}

async function generateAfterImage({ base64, mimeType, afterPreviewPrompt }) {
  const imageModel = GEMINI_IMAGE_MODEL || "gemini-2.5-flash-image";

  for (let attempt = 1; attempt <= 2; attempt++) {
    try {
      const response = await ai.models.generateContent({
        model: imageModel,
        contents: [
          {
            inlineData: {
              mimeType,
              data: base64,
            },
          },
          {
            text: [
              "Edit this portrait to show a realistic 'after skincare and styling upgrade' of the exact same person.",
              "Keep the exact same facial identity, bone structure, eye shape, and expressions.",
              "Clear up blemishes/acne and dry skin patches, refine eyebrows and haircut, and keep natural realistic skin texture.",
              afterPreviewPrompt || "",
            ]
              .filter(Boolean)
              .join(" "),
          },
        ],
        config: {
          responseModalities: ["IMAGE"],
        },
      });

      const parts = response?.candidates?.[0]?.content?.parts || [];
      for (const part of parts) {
        if (part.inlineData?.data && part.inlineData?.mimeType) {
          return `data:${part.inlineData.mimeType};base64,${part.inlineData.data}`;
        }
      }
      return null;
    } catch (err) {
      console.warn(`After image attempt ${attempt}/2 failed:`, err.message);
      if (isRetryableGeminiError(err) && attempt < 2) {
        await sleep(1500);
        continue;
      }
      return null;
    }
  }

  return null;
}

app.get("/health", async (_req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ ok: true, db: "connected" });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.post("/api/me", async (req, res) => {
  try {
    const tgUser = verifyTelegramInitData(req.body?.initData, BOT_TOKEN);
    if (!tgUser) {
      return res
        .status(401)
        .json({ error: "Открой приложение внутри Telegram Mini App." });
    }

    const user = await getUser(tgUser.id);
    const proActive = isPro(user);
    const freeLeft = proActive
      ? 999
      : Math.max(0, FREE_SCANS_LIMIT - user.freeScansUsed);

    res.json({
      user: {
        id: tgUser.id,
        firstName: tgUser.first_name || "Гость",
        username: tgUser.username || "",
      },
      isPro: proActive,
      proUntil: user.proUntil,
      freeScansLeft: freeLeft,
      freeScansLimit: FREE_SCANS_LIMIT,
      proPriceStars: Number(PRO_PRICE_STARS),
      proDays: Number(PRO_DAYS),
      history: user.history.slice(-5).reverse(),
    });
  } catch (err) {
    console.error("/api/me error:", err);
    res.status(500).json({ error: "Ошибка чтения профиля из базы." });
  }
});

app.post("/api/analyze", async (req, res) => {
  try {
    const tgUser = verifyTelegramInitData(req.body?.initData, BOT_TOKEN);
    if (!tgUser) {
      return res
        .status(401)
        .json({ error: "Недействительная сессия Telegram." });
    }

    const user = await getUser(tgUser.id);
    const proActive = isPro(user);

    if (!proActive && user.freeScansUsed >= FREE_SCANS_LIMIT) {
      return res.status(402).json({
        error:
          "Бесплатные сканы закончились. Активируй PRO за Telegram Stars для полного разбора.",
        code: "PAYWALL",
      });
    }

    const parsedImage = parseDataUrl(req.body?.imageDataUrl);
    if (!parsedImage) {
      return res
        .status(400)
        .json({ error: "Загрузи корректное фото (JPG, PNG или WEBP)." });
    }

    const bodyStats = {
      heightCm: req.body?.heightCm ? Number(req.body.heightCm) : null,
      weightKg: req.body?.weightKg ? Number(req.body.weightKg) : null,
      ageYears: req.body?.ageYears ? Number(req.body.ageYears) : null,
    };

    const fullAnalysis = await analyzeFaceWithGemini({
      ...parsedImage,
      bodyStats,
    });

    if (!fullAnalysis.hasFace) {
      return res.status(422).json({
        error:
          fullAnalysis.refusalReason ||
          "На фото не удалось распознать лицо. Загрузи чёткий портрет анфас.",
      });
    }

    if (!proActive) {
      user.freeScansUsed += 1;
    }

    const summaryRecord = {
      id: crypto.randomUUID(),
      createdAt: Date.now(),
      overallScore: fullAnalysis.overallScore,
      potentialScore: fullAnalysis.potentialScore,
      pslTier: fullAnalysis.pslTier,
      archetypeTitle: fullAnalysis.archetypeTitle,
      topCelebrity: proActive ? fullAnalysis.celebrities?.[0]?.name || "" : "",
    };

    user.history.push(summaryRecord);
    await saveUser(user);

    const freeLeft = proActive
      ? 999
      : Math.max(0, FREE_SCANS_LIMIT - user.freeScansUsed);

    res.json({
      analysis: proActive
        ? fullAnalysis
        : buildFreeAnalysisTeaser(fullAnalysis),
      afterImageDataUrl: null,
      isPro: proActive,
      freeScansLeft: freeLeft,
      lockedSections: !proActive,
    });
  } catch (err) {
    console.error("Analyze error:", err);
    res.status(500).json({
      error: isRetryableGeminiError(err)
        ? "Серверы Gemini сейчас перегружены (503). Подожди 5 секунд и нажми ещё раз."
        : `Ошибка ИИ-анализа: ${err.message || "попробуй другое фото"}`,
    });
  }
});

app.post("/api/after-preview", async (req, res) => {
  try {
    const tgUser = verifyTelegramInitData(req.body?.initData, BOT_TOKEN);
    if (!tgUser) {
      return res
        .status(401)
        .json({ error: "Недействительная сессия Telegram." });
    }

    const user = await getUser(tgUser.id);
    if (!isPro(user)) {
      return res.status(403).json({
        error: "Генерация «До / После» доступна только в PRO-подписке.",
        code: "PRO_REQUIRED",
      });
    }

    const parsedImage = parseDataUrl(req.body?.imageDataUrl);
    if (!parsedImage) {
      return res
        .status(400)
        .json({ error: "Загрузи корректное фото (JPG, PNG или WEBP)." });
    }

    const afterPreviewPrompt = String(req.body?.afterPreviewPrompt || "").slice(
      0,
      500
    );
    const afterImageDataUrl = await generateAfterImage({
      ...parsedImage,
      afterPreviewPrompt,
    });

    if (!afterImageDataUrl) {
      return res.status(502).json({
        error:
          "Модель генерации изображений не вернула картинку. Проверь GEMINI_IMAGE_MODEL в Render.",
      });
    }

    res.json({ afterImageDataUrl });
  } catch (err) {
    console.error("/api/after-preview error:", err);
    res.status(500).json({ error: "Ошибка генерации образа «После»." });
  }
});

app.post("/api/create-stars-invoice", async (req, res) => {
  try {
    const tgUser = verifyTelegramInitData(req.body?.initData, BOT_TOKEN);
    if (!tgUser) {
      return res
        .status(401)
        .json({ error: "Недействительная сессия Telegram." });
    }

    const starsAmount = Math.max(1, Number(PRO_PRICE_STARS) || 49);
    const payload = JSON.stringify({
      type: "vibecheck_pro",
      userId: tgUser.id,
      days: Number(PRO_DAYS) || 30,
      ts: Date.now(),
    });

    const invoiceLink = await callTelegramApi("createInvoiceLink", {
      title: `VibeCheck AI PRO (${PRO_DAYS} дней)`,
      description:
        "Полный разбор внешности и кожи, питание и тренировки, звёзды, стрижка, гардероб и «До / После».",
      payload,
      provider_token: "",
      currency: "XTR",
      prices: [
        {
          label: `PRO доступ на ${PRO_DAYS} дней`,
          amount: starsAmount,
        },
      ],
    });

    res.json({ invoiceLink });
  } catch (err) {
    console.error("Invoice error:", err);
    res.status(500).json({
      error: "Не удалось создать счёт Telegram Stars.",
    });
  }
});

app.post("/telegram/webhook", async (req, res) => {
  res.sendStatus(200);

  try {
    const update = req.body;

    if (update.pre_checkout_query) {
      await callTelegramApi("answerPreCheckoutQuery", {
        pre_checkout_query_id: update.pre_checkout_query.id,
        ok: true,
      });
      return;
    }

    const message = update.message;
    if (!message) {
      return;
    }

    const chatId = message.chat?.id;
    const text = message.text || "";

    if (message.successful_payment) {
      const payment = message.successful_payment;
      const chargeId = payment.telegram_payment_charge_id;
      let parsedPayload = {};
      try {
        parsedPayload = JSON.parse(payment.invoice_payload || "{}");
      } catch {
        parsedPayload = {};
      }

      const targetUserId = parsedPayload.userId || message.from?.id;
      if (targetUserId) {
        const isFirstProcess = await claimPaymentCharge(chargeId, targetUserId);
        if (isFirstProcess) {
          const user = await getUser(targetUserId);
          const days = Number(parsedPayload.days || PRO_DAYS || 30);
          const baseTime = Math.max(Date.now(), Number(user.proUntil || 0));
          user.proUntil = baseTime + days * 24 * 60 * 60 * 1000;
          await saveUser(user);
        }
      }

      if (chatId) {
        await callTelegramApi("sendMessage", {
          chat_id: chatId,
          text: `Оплата в Telegram Stars прошла! Доступ VibeCheck AI PRO активирован на ${PRO_DAYS} дней.`,
        });
      }
      return;
    }

    if (text.startsWith("/start")) {
      const cleanBaseUrl = getCleanBaseUrl();
      const miniAppUrl = cleanBaseUrl ? `${cleanBaseUrl}/` : "";
      const replyMarkup = miniAppUrl
        ? {
            inline_keyboard: [
              [{ text: "Открыть VibeCheck AI", web_app: { url: miniAppUrl } }],
            ],
          }
        : undefined;

      await callTelegramApi("sendMessage", {
        chat_id: chatId,
        text: "Загрузи фото в мини-приложении: разбор по PSL-шкале, сравнение со звёздами, питание, тренировки и стиль.",
        ...(replyMarkup ? { reply_markup: replyMarkup } : {}),
      });
    }
  } catch (err) {
    console.error("Webhook error:", err);
  }
});

app.get("*", (_req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

async function start() {
  await initDb();
  app.listen(Number(PORT), () => {
    console.log(`VibeCheck AI server running on port ${PORT}`);
  });
}

start().catch((err) => {
  console.error("Failed to start server:", err);
  process.exit(1);
});

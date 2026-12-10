// Provider registry: endpoint, task-type map, dan builder body createTask.
// Semua provider di sini memakai API JSON "createTask/getTaskResult" yang sama,
// kecuali NopeCHA (token langsung) dan FlareSolverr (Cloudflare, terpisah).
export const PROVIDERS = {
  twocaptcha: {
    label: "2Captcha",
    endpoint: "https://api.2captcha.com",
    balance: { method: "GET", path: "/getBalance?clientKey=", field: "balance" },
    types: {
      recaptcha_v2: "RecaptchaV2TaskProxyless",
      recaptcha_v3: "RecaptchaV3TaskProxyless",
      hcaptcha: "HCaptchaTaskProxyless",
      turnstile: "TurnstileTaskProxyless",
      image: "ImageToTextTask",
    },
  },
  anticaptcha: {
    label: "Anti-Captcha",
    endpoint: "https://api.anti-captcha.com",
    balance: { method: "POST", path: "/getBalance", field: "balance" },
    types: {
      recaptcha_v2: "RecaptchaV2TaskProxyless",
      recaptcha_v3: "RecaptchaV3TaskProxyless",
      hcaptcha: "HCaptchaTaskProxyless",
      turnstile: "TurnstileTaskProxyless",
      image: "ImageToTextTask",
    },
  },
  capsolver: {
    label: "CapSolver",
    endpoint: "https://api.capsolver.com",
    balance: { method: "POST", path: "/getBalance", field: "balance" },
    // CapSolver memakai kapitalisasi berbeda: ReCaptchaV2TaskProxyLess, TurnstileTaskProxyLess.
    types: {
      recaptcha_v2: "ReCaptchaV2TaskProxyLess",
      recaptcha_v3: "ReCaptchaV3TaskProxyLess",
      hcaptcha: "HCaptchaTaskProxyLess",
      turnstile: "TurnstileTaskProxyLess",
      image: "ImageToTextTask",
    },
  },
  capmonster: {
    label: "CapMonster Cloud",
    endpoint: "https://api.capmonster.cloud",
    balance: { method: "POST", path: "/getBalance", field: "balance" },
    types: {
      recaptcha_v2: "RecaptchaV2TaskProxyless",
      recaptcha_v3: "RecaptchaV3TaskProxyless",
      hcaptcha: "HCaptchaTaskProxyless",
      turnstile: "TurnstileTaskProxyless",
      image: "ImageToTextTask",
    },
  },
  yescaptcha: {
    label: "YesCaptcha",
    endpoint: "https://api.yescaptcha.com",
    balance: { method: "POST", path: "/getBalance", field: "balance" },
    types: {
      recaptcha_v2: "NoCaptchaTaskProxyless",
      recaptcha_v3: "RecaptchaV3TaskProxyless",
      hcaptcha: "HCaptchaTaskProxyless",
      turnstile: "TurnstileTaskProxyless",
      image: "ImageToTextTask",
    },
  },
  nopecha: {
    label: "NopeCHA",
    endpoint: "https://api.nopecha.com",
    direct: true,
    types: {
      recaptcha_v2: "recaptcha2",
      recaptcha_v3: "recaptcha3",
      hcaptcha: "hcaptcha",
      turnstile: "turnstile",
      image: "image",
    },
  },
};

export const TYPES = ["recaptcha_v2", "recaptcha_v3", "hcaptcha", "turnstile", "image", "cloudflare"];

export function providerIds() {
  return Object.keys(PROVIDERS);
}

export function supports(providerId, type) {
  const p = PROVIDERS[providerId];
  return !!p && !!p.types?.[type];
}

// Body `task` untuk createTask (tanpa clientKey). NopeCHA memakai flat body.
export function buildTask(providerId, type, args = {}) {
  const p = PROVIDERS[providerId];
  if (!p) throw new Error(`provider tidak dikenal: ${providerId}`);
  if (!supports(providerId, type)) throw new Error(`${p.label} tidak mendukung tipe ${type}`);
  const websiteURL = args.url;
  const websiteKey = args.sitekey;

  if (type !== "image" && type !== "cloudflare") {
    if (!websiteURL) throw new Error("argumen `url` wajib untuk tipe ini");
    if (!websiteKey) throw new Error("argumen `sitekey` wajib untuk tipe ini");
  }

  if (type === "image") {
    const body = String(args.images?.[0] || args.image || "").replace(/^data:image\/\w+;base64,/, "");
    if (!body) throw new Error("argumen `images` (base64) wajib untuk tipe image");
    return { type: p.types.image, body };
  }

  const task = { type: p.types[type], websiteURL, websiteKey };
  if (type === "recaptcha_v3") {
    task.pageAction = args.action || "verify";
    task.minScore = typeof args.minScore === "number" ? args.minScore : 0.7;
  }
  if (type === "turnstile") {
    if (args.action) task.action = args.action;
    if (args.cdata) task.cdata = args.cdata;
  }
  return task;
}

export function normalizeSolution(providerId, type, solution = {}) {
  const token =
    solution.gRecaptchaResponse ||
    solution.token ||
    solution.recaptchaToken ||
    solution.text ||
    null;
  return {
    type,
    provider: providerId,
    token,
    text: solution.text || null,
    raw: solution,
  };
}

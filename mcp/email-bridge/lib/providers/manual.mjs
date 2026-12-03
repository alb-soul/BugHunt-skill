// Provider tanpa API publik yang stabil, atau dilindungi CAPTCHA/Cloudflare challenge.
// Bridge TIDAK mem-bypass captcha. Provider ini tidak ikut fallback otomatis; mereka
// menjadi opsi terakhir yang dikerjakan lewat browser (agent membuka URL inbox, atau
// user mengambil alamat lalu mendaftarkannya dengan email_manual_add).
import { randLocal } from "../util.mjs";

function manual(id, name, site, { note, fixedDomain, inboxUrl } = {}) {
  return {
    id,
    name,
    site,
    kind: "manual",
    publicInbox: true,
    note,
    // Hanya provider dengan nama inbox bebas (fixedDomain) yang bisa dibuat tanpa browser.
    canGenerate: Boolean(fixedDomain),
    ready: () => ({ ok: true, manual: true }),
    async create() {
      if (!fixedDomain) return null;
      return { address: `${randLocal()}@${fixedDomain}`, secret: {} };
    },
    inboxUrl(rec) {
      return inboxUrl ? inboxUrl(rec.address.split("@")[0], rec.address) : site;
    },
  };
}

export const MANUAL = [
  manual("yopmail", "YOPmail", "https://yopmail.com", {
    fixedDomain: "yopmail.com",
    inboxUrl: (local) => `https://yopmail.com/en/?login=${encodeURIComponent(local)}`,
    note: "Nama inbox bebas; baca via web (kadang captcha). Inbox publik.",
  }),
  manual("tmailor", "Tmailor", "https://tmailor.com", { note: "Dilindungi Cloudflare Turnstile — buka di browser." }),
  manual("tempinbox", "Tempinbox.xyz", "https://tempinbox.xyz", { note: "reCAPTCHA — buka di browser." }),
  manual("emailondeck", "EmailOnDeck", "https://www.emailondeck.com", { note: "hCaptcha — buka di browser." }),
  manual("emailnator", "Emailnator", "https://www.emailnator.com", { note: "CAPTCHA — buka di browser (Gmail-dot alias)." }),
  manual("tempmailspot", "TempMailSpot", "https://tempmailspot.com", { note: "CAPTCHA — buka di browser." }),
  manual("oneoff", "One-off.email", "https://one-off.email", { note: "Tidak ada API publik — buka di browser." }),
  manual("mohmal", "Mohmal", "https://www.mohmal.com/en", { note: "Tidak ada API publik — buka di browser." }),
  manual("tenminutemail", "10 Minute Mail", "https://10minutemail.com", { note: "Endpoint sesi diblokir untuk klien non-browser — buka di browser; alamat hidup 10 menit." }),
  manual("tempmailorg-web", "Temp-Mail.org (web)", "https://temp-mail.org", { note: "Cloudflare challenge; pakai provider 'tempmailorg' (RapidAPI key) untuk jalur otomatis." }),
];

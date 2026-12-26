const { createHmac, createHash, timingSafeEqual } = require("crypto");

const COOKIE = "sara_admin";
// For raw files Cloudinary treats the extension as part of the public_id —
// it appended ".json" on upload, so the read must look for the same name.
const CONTENT_PUBLIC_ID = "sara-radwan/cms-content.json";

function getCookie(header, name) {
  if (!header) return null;
  const m = header.match(new RegExp(`(?:^|;\\s*)${name}=([^;]+)`));
  return m ? m[1] : null;
}

function isAuthenticated(event) {
  const { SESSION_SECRET } = process.env;
  if (!SESSION_SECRET) return false;
  const token = getCookie(event.headers.cookie, COOKIE);
  if (!token) return false;
  try {
    const raw = Buffer.from(token, "base64url").toString("utf8");
    const parts = raw.split("|");
    if (parts.length !== 4) return false;
    const [email, expiresStr, nonce, sig] = parts;
    if (Date.now() > parseInt(expiresStr, 10)) return false;
    const payload = `${email}|${expiresStr}|${nonce}`;
    const expected = createHmac("sha256", SESSION_SECRET).update(payload).digest("hex");
    const a = Buffer.from(sig);
    const b = Buffer.from(expected);
    if (a.length !== b.length) return false;
    return timingSafeEqual(a, b);
  } catch { return false; }
}

// Returns { data, trace }. The trace records every step; it is kept for
// server-side diagnosis but is never sent to the browser, so a failure here
// simply yields null and the site falls back to its built-in defaults.
async function readContent() {
  const trace = [];
  const { CLOUDINARY_CLOUD_NAME, CLOUDINARY_API_KEY, CLOUDINARY_API_SECRET } = process.env;

  trace.push({
    step: "env",
    cloudName: CLOUDINARY_CLOUD_NAME || "MISSING",
    apiKeySet: Boolean(CLOUDINARY_API_KEY),
    apiSecretSet: Boolean(CLOUDINARY_API_SECRET),
  });

  if (!CLOUDINARY_CLOUD_NAME || !CLOUDINARY_API_KEY || !CLOUDINARY_API_SECRET) {
    trace.push({ step: "abort", reason: "Cloudinary env vars missing in Netlify" });
    return { data: null, trace };
  }

  const creds = Buffer.from(`${CLOUDINARY_API_KEY}:${CLOUDINARY_API_SECRET}`).toString("base64");

  // Step 1 — Admin API lookup for the resource's versioned URL.
  let secureUrl;
  try {
    const metaUrl = `https://api.cloudinary.com/v1_1/${CLOUDINARY_CLOUD_NAME}/resources/raw/upload?public_ids[]=${encodeURIComponent(CONTENT_PUBLIC_ID)}`;
    const metaRes = await fetch(metaUrl, { headers: { Authorization: `Basic ${creds}` } });
    const metaBody = await metaRes.text();

    trace.push({
      step: "adminApi",
      status: metaRes.status,
      body: metaBody.slice(0, 400),
    });

    if (!metaRes.ok) return { data: null, trace };

    const parsed = JSON.parse(metaBody);
    if (!parsed.resources || parsed.resources.length === 0) {
      trace.push({ step: "abort", reason: `No resource found with public_id "${CONTENT_PUBLIC_ID}" — nothing has been published yet, or it was saved under a different name.` });
      // List what raw files DO exist, so a name mismatch is visible.
      try {
        const listRes = await fetch(
          `https://api.cloudinary.com/v1_1/${CLOUDINARY_CLOUD_NAME}/resources/raw?max_results=50`,
          { headers: { Authorization: `Basic ${creds}` } }
        );
        const listBody = await listRes.json();
        trace.push({
          step: "listAllRawFiles",
          status: listRes.status,
          found: (listBody.resources || []).map(r => r.public_id),
        });
      } catch (err) {
        trace.push({ step: "listAllRawFiles", error: err.message });
      }
      return { data: null, trace };
    }
    secureUrl = parsed.resources[0].secure_url;
    trace.push({ step: "resolvedUrl", secureUrl });
  } catch (err) {
    trace.push({ step: "adminApi", error: err.message });
    return { data: null, trace };
  }

  // Step 2 — fetch the JSON from the versioned URL (never CDN-stale).
  try {
    const fileRes = await fetch(secureUrl);
    const fileBody = await fileRes.text();
    trace.push({ step: "fetchFile", status: fileRes.status, bytes: fileBody.length });

    if (!fileRes.ok) return { data: null, trace };

    const data = JSON.parse(fileBody);
    trace.push({ step: "parsed", projectCount: data?.projects?.length ?? "n/a" });
    return { data, trace };
  } catch (err) {
    trace.push({ step: "fetchFile", error: err.message });
    return { data: null, trace };
  }
}

async function writeContent(data) {
  const { CLOUDINARY_CLOUD_NAME, CLOUDINARY_API_KEY, CLOUDINARY_API_SECRET } = process.env;
  if (!CLOUDINARY_CLOUD_NAME || !CLOUDINARY_API_KEY || !CLOUDINARY_API_SECRET) {
    throw new Error("Cloudinary credentials not configured in Netlify environment variables.");
  }

  const jsonString = JSON.stringify(data);
  const timestamp = Math.round(Date.now() / 1000);
  const publicId = CONTENT_PUBLIC_ID;

  const paramsToSign = `overwrite=true&public_id=${publicId}&timestamp=${timestamp}`;
  const signature = createHash("sha1")
    .update(paramsToSign + CLOUDINARY_API_SECRET)
    .digest("hex");

  const boundary = `----FormBoundary${timestamp}`;
  const field = (name, value) =>
    `--${boundary}\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${value}\r\n`;

  const parts = [
    Buffer.from(field("api_key", CLOUDINARY_API_KEY)),
    Buffer.from(field("timestamp", String(timestamp))),
    Buffer.from(field("public_id", publicId)),
    Buffer.from(field("overwrite", "true")),
    Buffer.from(field("signature", signature)),
    Buffer.from(
      `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="content.json"\r\nContent-Type: application/json\r\n\r\n`
    ),
    Buffer.from(jsonString),
    Buffer.from(`\r\n--${boundary}--\r\n`),
  ];

  const body = Buffer.concat(parts);

  const res = await fetch(
    `https://api.cloudinary.com/v1_1/${CLOUDINARY_CLOUD_NAME}/raw/upload`,
    {
      method: "POST",
      headers: {
        "Content-Type": `multipart/form-data; boundary=${boundary}`,
        "Content-Length": String(body.byteLength),
      },
      body,
    }
  );

  const resBody = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(resBody.error?.message || `Cloudinary save failed (${res.status})`);
  }
  // Return what Cloudinary actually stored, so callers can verify the public_id.
  return { storedPublicId: resBody.public_id, url: resBody.secure_url, bytes: resBody.bytes };
}

// ── Asset URL normalisation, applied as content is served ────────────────────
//
// Both fixes below are done here rather than in the stored content so they
// apply to everything already saved AND to anything uploaded from now on,
// without anyone having to remember.

// A bare filename as saved by the editor, e.g. "education-spread.jpg".
const BARE_FILENAME = /^[A-Za-z0-9._-]+\.(jpe?g|png|svg|webp|gif)$/i;

// A Cloudinary delivery URL: prefix + everything after /upload/.
const CLOUDINARY_UPLOAD = /^(https:\/\/res\.cloudinary\.com\/[^/]+\/image\/upload\/)(.+)$/;

// f_auto picks WebP/AVIF per browser, q_auto compresses, w_1600 caps the width
// at roughly twice the largest slot the design ever renders.
const DELIVERY = "f_auto,q_auto,w_1600";

// Images replaced under a new filename, so browsers holding the old file for up
// to 30 days fetch the new one straight away.
const RENAMED_ASSETS = {
  "/media/emerald.png": "/media/emerald-website.png",
  "/media/dais.jpg": "/media/dais-cover.jpg",
  "/media/Sara-Radwan-Brand-Strategist.pdf": "/media/sara-radwan-cv.pdf",
};

function normaliseAsset(value) {
  if (typeof value !== "string" || !value) return value;
  if (Object.hasOwn(RENAMED_ASSETS, value)) return RENAMED_ASSETS[value];

  // A bare filename resolves against the current route (/project/<id>/<file>)
  // and 404s. Everything shipped with the site lives under /media/.
  if (BARE_FILENAME.test(value)) return "/media/" + value;

  const m = value.match(CLOUDINARY_UPLOAD);
  if (!m) return value;
  const rest = m[2];

  // Never transform a PDF. Cloudinary responds to a delivery transform on a
  // .pdf by flattening it to a single image, which breaks the page-by-page
  // document viewer that reads these URLs.
  if (/\.pdf(\?|$)/i.test(rest)) return value;

  // Anything not starting with a version segment already carries a
  // transformation, so leave it exactly as it is.
  if (!/^v\d+\//.test(rest)) return value;

  return m[1] + DELIVERY + "/" + rest;
}

function normaliseAssets(node) {
  if (typeof node === "string") return normaliseAsset(node);
  if (Array.isArray(node)) return node.map(normaliseAssets);
  if (node && typeof node === "object") {
    const out = {};
    for (const key of Object.keys(node)) out[key] = normaliseAssets(node[key]);
    return out;
  }
  return node;
}

// ── Retired entries ──────────────────────────────────────────────────────────
//
// Left out as content is served, to visitors and to the editor alike, so the
// next publish from /admin saves the content without them. Exact matches only:
// nothing else in the saved content is touched.
const RETIRED_PROJECT_IDS = ["social-dar"];

function isRetiredMilestone(entry) {
  return Boolean(entry) && String(entry.year).trim() === "2021" &&
    /^co-?founder$/i.test(String(entry.title).trim());
}

function removeRetired(data) {
  const out = { ...data };
  if (Array.isArray(data.projects)) {
    out.projects = data.projects.filter((p) => !p || !RETIRED_PROJECT_IDS.includes(p.id));
  }
  if (data.home && Array.isArray(data.home.timeline)) {
    out.home = { ...data.home, timeline: data.home.timeline.filter((e) => !isRetiredMilestone(e)) };
  }
  return out;
}

// ── SCAD project images ──────────────────────────────────────────────────────
//
// Fills in the SCAD project while its saved copy still has no main image. Once
// the project is saved from /admin this stops applying, so later edits win.
const SCAD_CREDIT = "All illustrations and layouts are my own work, made without AI.";

function fillScad(data) {
  if (!Array.isArray(data.projects)) return data;
  return {
    ...data,
    projects: data.projects.map((p) => {
      if (!p || p.id !== "scad-annual-report" || p.image) return p;
      return {
        ...p,
        year: "2025",
        image: "/media/scad-cover.jpg",
        gallery: [1, 2, 3, 4, 6, 7].map((n) => `/media/scad-spread-${n}.jpg`),
        body: [...(p.body || []), SCAD_CREDIT],
      };
    }),
  };
}

// Mockup covers. Only a project's main image is swapped, so the flat artwork
// stays available in galleries.
const MOCKUP_COVERS = {
  "/media/adfd.jpg": "/media/adfd-guide-cover.jpg",
  "/media/dm-programs.jpg": "/media/dmx-posters-cover.jpg",
  "/media/dm-impactmakers.jpg": "/media/impact-makers-cover.jpg",
  "/media/uae-aid-sdgs.jpg": "/media/uae-aid-cover.jpg",
};

// Everything made for UAE Aid, not only the annual report. Applies only while
// the saved project still has its earlier cover and an empty gallery, so later
// edits made in the editor win.
const UAE_AID = {
  year: "2025–2026",
  image: "/media/uae-agency-cover.jpg",
  subtitle: "UAE Aid Agency, Annual Report, Brochures & Exhibition Stand",
  gallery: [
    "/media/uae-1-report.jpg",
    "/media/uae-3-brochure-2024.jpg",
    "/media/uae-4-brochure-2025-open.jpg",
    "/media/uae-5-digital-publication.jpg",
    "/media/uae-6-stand.jpg",
    "/media/uae-7-stand-graphics.jpg"
  ],
  deliverables: [
    "Full annual report design, Arabic & English",
    "Cover design & diplomatic brand application",
    "Data visualisation & infographics",
    "Editorial layout system",
    "\"At a Glance 2024\" brochure, Arabic & English",
    "2025 brochure",
    "Digital publication, \"From Emergency Response to Lasting Impact\"",
    "Exhibition stand graphics",
    "Print-ready and digital files"
  ],
};
const UAE_AID_NOTE =
  "The work grew beyond the annual report: an \"At a Glance\" brochure in Arabic and English, an illustrated 2025 brochure, a digital publication, and the graphics for an exhibition stand, from the main story wall to the reception desk and hanging banners.";

function fillUaeAid(data) {
  if (!Array.isArray(data?.projects)) return data;
  return {
    ...data,
    projects: data.projects.map((p) =>
      p?.id === "mofa-uae-aid" && p.image === "/media/uae-aid-cover.jpg" && !p.gallery?.length
        ? { ...p, ...UAE_AID, body: [...(p.body || []), UAE_AID_NOTE] }
        : p
    ),
  };
}

// The DMX and Erth Dubai material is Arabic only. Each wording changes only while the saved
// text is still the original, so later edits made in the editor win.
const ARABIC_ONLY_WORDING = {
  "Arabic · English": "Arabic",
  "Campaign creative for Dubai Municipality's DMX initiative, bilingual posters and HTML emailers for internal and public-facing channels.":
    "Campaign creative for Dubai Municipality's DMX initiative, Arabic posters and HTML emailers for internal and public-facing channels.",
  "Campaign poster suite, Arabic & English": "Campaign poster suite, Arabic",
  "Bilingual copy integration": "Arabic copy integration",
  "Bilingual presentation, Arabic & English": "Arabic presentation",
};

function correctArabicOnly(data) {
  if (!Array.isArray(data?.projects)) return data;
  const fix = (t) => (Object.hasOwn(ARABIC_ONLY_WORDING, t) ? ARABIC_ONLY_WORDING[t] : t);
  return {
    ...data,
    projects: data.projects.map((p) =>
      ["dm-dmx-campaign", "dm-erth-dubai"].includes(p?.id)
        ? { ...p, languages: fix(p.languages), summary: fix(p.summary), deliverables: p.deliverables?.map(fix) }
        : p
    ),
  };
}

// Erth Dubai images, only while the saved project has none.
function fillErthDubai(data) {
  if (!Array.isArray(data?.projects)) return data;
  return {
    ...data,
    projects: data.projects.map((p) =>
      p?.id === "dm-erth-dubai" && !p.image && !p.gallery?.length
        ? {
            ...p,
            image: "/media/erth-dubai-cover.jpg",
            gallery: ["/media/erth-1-chapters.jpg", "/media/erth-2-landmarks.jpg"],
          }
        : p
    ),
  };
}

// Singbasy: images and the brand's own spelling, only while the saved project
// has no images. The id, and so the page address, stays the same.
function fillSingbasy(data) {
  if (!Array.isArray(data?.projects)) return data;
  const spell = (t) => (typeof t === "string" ? t.replaceAll("Singbassy", "Singbasy") : t);
  return {
    ...data,
    projects: data.projects.map((p) =>
      p?.id === "singbassy" && !p.image && !p.gallery?.length
        ? {
            ...p,
            title: spell(p.title),
            client: spell(p.client),
            summary: spell(p.summary),
            body: p.body?.map(spell),
            deliverables: [...(p.deliverables || []), "Packaging concept, visualised with AI tools"],
            image: "/media/singbasy-cover.jpg",
            gallery: ["/media/singbasy-1-system.jpg", "/media/singbasy-2-packaging.jpg"],
          }
        : p
    ),
  };
}

const MOCKUP_GALLERIES = {
  "dm-dmx-campaign": ["/media/dmx-1-emailers.jpg", "/media/dmx-2-screens.jpg", "/media/dmx-3-social.jpg"],
};

const MOCKUP_CREDITS = {
  "dm-dmx-campaign": "Created with We Do Advertising & Publicity.",
};

function addCredit(p) {
  const credit = MOCKUP_CREDITS[p.id];
  const body = p.body || [];
  return credit && !body.includes(credit) ? [...body, credit] : p.body;
}

function useMockupCovers(data) {
  if (!Array.isArray(data.projects)) return data;
  return {
    ...data,
    projects: data.projects.map((p) =>
      p && Object.hasOwn(MOCKUP_COVERS, p.image)
        ? { ...p, image: MOCKUP_COVERS[p.image], gallery: p.gallery?.length ? p.gallery : MOCKUP_GALLERIES[p.id] || p.gallery, body: addCredit(p) }
        : p
    ),
  };
}

// ── Move Towards More project ────────────────────────────────────────────────
//
// Same rule as SCAD: applies only while the saved copy has no main image, so
// anything saved later from /admin wins.
const MOVE_PROJECT = {
  "subtitle": "بنتحوّل, Move Towards More",
  "summary": "Campaign identity for بنتحوّل, Move Towards More, Dubai Municipality's internal campaign preparing thousands of employees for the move to its new building.",
  "body": [
    "Move Towards More, بنتحوّل نحو الأكثر, was a large-scale internal campaign preparing Dubai Municipality's workforce for the move to its new building. Change communications inside government entities requires balance: enough momentum for genuine engagement, enough credibility to be taken seriously.",
    "The creative direction built on the Arabic verb form بنتحول, a collective first-person construction placing every employee inside the transformation, not as a passive recipient but as an active participant.",
    "Created with We Do Advertising & Publicity."
  ],
  "deliverables": [
    "Campaign concept, بنتحوّل (Move Towards More)",
    "Campaign identity & visual system",
    "Creative direction, all internal touchpoints",
    "Bilingual Arabic & English assets",
    "Environmental graphics & digital communications"
  ],
  "image": "/media/move-cover.jpg",
  "gallery": [
    "/media/move-1-teasers.jpg",
    "/media/move-2-icons.jpg",
    "/media/move-3-values.jpg",
    "/media/move-4-facilities.jpg",
    "/media/move-5-screens.jpg",
    "/media/move-6-stickers.jpg"
  ],
  "videos": [
    "/media/move-video-values.html",
    "/media/move-video-teaser.html"
  ]
};

function fillMove(data) {
  if (!Array.isArray(data.projects)) return data;
  return {
    ...data,
    projects: data.projects.map((p) =>
      p && p.id === "dm-bntahawwal" && !p.image ? { ...p, ...MOVE_PROJECT } : p
    ),
  };
}

exports.handler = async function (event) {
  // GET — load content (public).
  if (event.httpMethod === "GET") {
    // The editor must never be served a cached copy: publishing and then
    // reloading /admin within the cache window would load stale content and
    // silently revert the edit on the next save.
    const isEditor = isAuthenticated(event);
    try {
      const { data } = await readContent();

      return {
        statusCode: 200,
        headers: {
          "Content-Type": "application/json",
          // Visitors are served from the CDN for a minute, which keeps the
          // Cloudinary Admin API off the hot path under traffic. Published
          // changes go live within 60 seconds.
          "Cache-Control": isEditor
            ? "no-store"
            : "public, max-age=0, s-maxage=60",
          Vary: "Cookie",
        },
        body: JSON.stringify(data ? fillSingbasy(fillErthDubai(correctArabicOnly(fillUaeAid(useMockupCovers(normaliseAssets(fillMove(fillScad(removeRetired(data))))))))) : null),
      };
    } catch {
      // The site renders its built-in defaults when content is null, so a
      // failure here degrades rather than breaking the page.
      return {
        statusCode: 200,
        headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
        body: "null",
      };
    }
  }

  // PUT — save content (admin only)
  if (event.httpMethod === "PUT") {
    if (!isAuthenticated(event)) {
      return { statusCode: 401, body: JSON.stringify({ message: "Unauthorized" }) };
    }
    try {
      const data = JSON.parse(event.body);
      const stored = await writeContent(data);
      return { statusCode: 200, body: JSON.stringify({ success: true, ...stored }) };
    } catch (err) {
      return { statusCode: 500, body: JSON.stringify({ message: err.message }) };
    }
  }

  return { statusCode: 405, body: JSON.stringify({ message: "Method not allowed" }) };
};

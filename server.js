const express = require("express");
const path = require("path");
const dns = require("node:dns").promises;
const http = require("node:http");
const https = require("node:https");
const net = require("node:net");
const crypto = require("node:crypto");
const ipaddr = require("ipaddr.js");

const app = express();
app.use(express.urlencoded({ extended: false }));
app.use(express.static(path.join(__dirname, "public")));

const MAX_REDIRECTS = 5;
const MAX_RESPONSE_BYTES = 1024 * 1024;
const FETCH_TIMEOUT_MS = 8000;

class UnsafeUrlError extends Error {}

function isPublicAddress(address) {
  try {
    return ipaddr.process(address).range() === "unicast";
  } catch {
    return false;
  }
}

async function resolvePublicAddress(hostname) {
  const unwrappedHostname = hostname.replace(/^\[|\]$/g, "");
  if (net.isIP(unwrappedHostname)) {
    if (!isPublicAddress(unwrappedHostname)) {
      throw new UnsafeUrlError("URL must resolve to a public address.");
    }
    return unwrappedHostname;
  }

  const addresses = await dns.lookup(hostname, { all: true, verbatim: true });
  if (addresses.length === 0 || addresses.some(({ address }) => !isPublicAddress(address))) {
    throw new UnsafeUrlError("URL must resolve only to public addresses.");
  }
  return addresses[0].address;
}

function requestUrl(url, address) {
  const transport = url.protocol === "https:" ? https : http;
  const hostname = url.hostname.replace(/^\[|\]$/g, "");
  const family = net.isIP(address);
  const options = {
    protocol: url.protocol,
    hostname,
    port: url.port || undefined,
    path: `${url.pathname}${url.search}`,
    method: "GET",
    agent: false,
    lookup: (_hostname, lookupOptions, callback) => {
      if (lookupOptions.all) {
        callback(null, [{ address, family }]);
      } else {
        callback(null, address, family);
      }
    }
  };

  return new Promise((resolve, reject) => {
    const request = transport.request(options, (response) => {
      const location = response.headers.location;
      if ([301, 302, 303, 307, 308].includes(response.statusCode) && location) {
        response.resume();
        response.once("end", () => resolve({
          status: response.statusCode,
          location
        }));
        return;
      }

      const chunks = [];
      let size = 0;
      response.on("data", (chunk) => {
        size += chunk.length;
        if (size > MAX_RESPONSE_BYTES) {
          request.destroy(new Error("Preview response exceeded the size limit."));
          return;
        }
        chunks.push(chunk);
      });
      response.once("end", () => resolve({
        status: response.statusCode,
        body: Buffer.concat(chunks).toString("utf8")
      }));
      response.once("error", reject);
    });

    request.setTimeout(FETCH_TIMEOUT_MS, () => {
      request.destroy(new Error("Preview request timed out."));
    });
    request.once("error", reject);
    request.end();
  });
}

async function fetchPublicUrl(value, redirects = 0) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new UnsafeUrlError("Please enter a valid URL.");
  }

  if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) {
    throw new UnsafeUrlError("Only public HTTP(S) URLs can be previewed.");
  }

  const address = await resolvePublicAddress(url.hostname);
  const response = await requestUrl(url, address);
  if (response.location) {
    if (redirects >= MAX_REDIRECTS) {
      throw new Error("Preview request exceeded the redirect limit.");
    }
    return fetchPublicUrl(new URL(response.location, url).href, redirects + 1);
  }
  return response;
}

const saved = [
  {
    url: "https://example.edu/robotics",
    title: "Robotics club",
    snippet: "Shop hours, ride board, and the missing hex-driver thread."
  },
  {
    url: "https://example.edu/film",
    title: "Film society",
    snippet: "Thursday screening in the basement theater. Bring a chair."
  }
];

function extract(html) {
  const title = (html.match(/<title>([^<]*)<\/title>/i) || [, ""])[1].trim();
  const text = html.replace(/<script[\s\S]*?<\/script>/gi, " ").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
  return {
    title: title || text.slice(0, 60) || "Untitled",
    snippet: text.slice(0, 240)
  };
}

app.get("/health", (_req, res) => {
  res.json({ ok: true });
});

app.get("/internal", (req, res) => {
  const username = process.env.INTERNAL_USER;
  const password = process.env.INTERNAL_PASSWORD;
  if (!username || !password) {
    return res.status(503).send("Internal route authentication is not configured.");
  }
  const expected = `Basic ${Buffer.from(`${username}:${password}`).toString("base64")}`;
  const supplied = req.get("authorization") || "";
  const expectedHash = crypto.createHash("sha256").update(expected).digest();
  const suppliedHash = crypto.createHash("sha256").update(supplied).digest();
  if (!crypto.timingSafeEqual(expectedHash, suppliedHash)) {
    res.set("WWW-Authenticate", 'Basic realm="Internal", charset="UTF-8"');
    return res.status(401).send("Authentication required.");
  }
  res.type("text/plain").send(
    "Desk note. Not for the public preview list. Release code PREVIEW-4418. Rotate after the spring screening."
  );
});

app.get("/", (_req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

app.post("/preview", async (req, res) => {
  const url = String(req.body.url || "").trim();
  if (!url) {
    return res.status(400).send(page("Paste a URL.", saved, null));
  }
  try {
    const response = await fetchPublicUrl(url);
    const card = { url, ...extract(response.body), status: response.status };
    res.send(page(null, saved, card));
  } catch (err) {
    if (err instanceof UnsafeUrlError) {
      return res.status(400).send(page(err.message, saved, null));
    }
    console.error("Preview fetch failed:", err.message);
    res.status(502).send(page("Could not fetch that URL.", saved, null));
  }
});

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function page(error, cards, fresh) {
  const list = cards
    .map(
      (card) => `<article class="card"><h2>${escapeHtml(card.title)}</h2><p>${escapeHtml(card.snippet)}</p><p class="url">${escapeHtml(card.url)}</p></article>`
    )
    .join("");
  const result = fresh
    ? `<article class="card fresh"><p class="status">${fresh.status}</p><h2>${escapeHtml(fresh.title)}</h2><p>${escapeHtml(fresh.snippet)}</p><p class="url">${escapeHtml(fresh.url)}</p></article>`
    : "";
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Preview</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body>
  <div class="shell">
    <header class="top">
      <a class="brand" href="/"><span class="mark">Pv</span><span><strong>Preview</strong><em>Club link cards</em></span></a>
    </header>
    <main>
      <section class="hero">
        <h1>Paste a club URL. Get a card.</h1>
        <p class="lede">Preview fetches the page and keeps the title and the first lines. No account required.</p>
      </section>
      <form method="post" action="/preview" class="stack">
        <label><span>URL</span><input name="url" type="url" placeholder="https://..." required></label>
        <button type="submit">Preview</button>
      </form>
      ${error ? `<p class="flash">${escapeHtml(error)}</p>` : ""}
      ${result}
      <h2 class="section">Saved cards</h2>
      ${list}
    </main>
    <footer>Preview is unofficial. It only reads what the URL returns.</footer>
  </div>
</body>
</html>`;
}

const port = Number(process.env.PORT || 3000);
app.listen(port, "0.0.0.0", () => {
  console.log(`Preview listening on ${port}`);
});

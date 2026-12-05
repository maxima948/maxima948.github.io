// On submit: encrypts the data in the browser, then appends it as one line
// to a single file (data/submissions.jsonl) in the private repo, via the
// GitHub Contents API. No intermediary server.
// Even if the GitHub token is extracted, the attacker only sees ciphertext —
// decryption requires the private key, which never leaves the administrator's
// machine.

const DATA_PATH = "data/submissions.jsonl";

function b64ToBuf(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes.buffer;
}

function bufToB64(buf) {
  const bytes = new Uint8Array(buf);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function utf8ToB64(str) {
  return btoa(unescape(encodeURIComponent(str)));
}

function b64ToUtf8(b64) {
  return decodeURIComponent(escape(atob(b64)));
}

async function importRsaPublicKey(b64) {
  return crypto.subtle.importKey(
    "spki",
    b64ToBuf(b64),
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["encrypt"]
  );
}

// Hybrid encryption: the data itself is encrypted with AES-GCM, and the
// AES key is encrypted with RSA-OAEP. The browser only ever holds the
// public key, so it can encrypt but never decrypt.
async function encryptPayload(plainObj, rsaPublicKey) {
  const aesKey = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt"]
  );
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = new TextEncoder().encode(JSON.stringify(plainObj));

  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    aesKey,
    plaintext
  );

  const rawAesKey = await crypto.subtle.exportKey("raw", aesKey);
  const encryptedAesKey = await crypto.subtle.encrypt(
    { name: "RSA-OAEP" },
    rsaPublicKey,
    rawAesKey
  );

  return {
    v: 1,
    k: bufToB64(encryptedAesKey), // AES key, encrypted with RSA
    iv: bufToB64(iv.buffer),
    d: bufToB64(ciphertext), // data, encrypted with AES-GCM
  };
}

async function getCurrentFile(apiUrl) {
  const res = await fetch(`${apiUrl}?ref=${CONFIG.GITHUB_BRANCH}`, {
    headers: {
      Authorization: `Bearer ${CONFIG.GITHUB_TOKEN}`,
      Accept: "application/vnd.github+json",
    },
  });
  if (res.status === 404) return { content: "", sha: null };
  if (!res.ok) throw new Error(`GitHub read error (${res.status})`);
  const json = await res.json();
  const content = json.content ? b64ToUtf8(json.content.replace(/\n/g, "")) : "";
  return { content, sha: json.sha };
}

async function appendLineToPrivateRepo(line) {
  const apiUrl = `https://api.github.com/repos/${CONFIG.GITHUB_OWNER}/${CONFIG.GITHUB_REPO}/contents/${DATA_PATH}`;

  const maxRetries = 5;
  for (let attempt = 0; attempt < maxRetries; attempt++) {
    const current = await getCurrentFile(apiUrl);
    const newContent = current.content ? current.content + "\n" + line : line;

    const body = {
      message: "new preference submission",
      content: utf8ToB64(newContent),
      branch: CONFIG.GITHUB_BRANCH,
    };
    if (current.sha) body.sha = current.sha;

    const res = await fetch(apiUrl, {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${CONFIG.GITHUB_TOKEN}`,
        Accept: "application/vnd.github+json",
        "Content-Type": "application/json",
      },
      body: JSON.stringify(body),
    });

    if (res.ok) return;

    // 409 = someone else updated the file in between; retry with fresh sha.
    if (res.status === 409 && attempt < maxRetries - 1) continue;

    const errText = await res.text();
    throw new Error(`GitHub API error (${res.status}): ${errText}`);
  }
}

const form = document.getElementById("form");
const btn = document.getElementById("btn");
const msg = document.getElementById("msg");

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  msg.textContent = "";
  msg.className = "msg";
  btn.disabled = true;
  btn.textContent = "Submitting...";

  try {
    const fullname = document.getElementById("fullname").value.trim();
    const preference = document.getElementById("preference").value.trim();

    if (!fullname || !preference) throw new Error("Please fill in all fields.");

    const rsaPublicKey = await importRsaPublicKey(CONFIG.RSA_PUBLIC_KEY_B64);
    const encrypted = await encryptPayload(
      { fullname, preference, timestamp: new Date().toISOString() },
      rsaPublicKey
    );

    await appendLineToPrivateRepo(JSON.stringify(encrypted));

    msg.textContent = "Thank you, your response has been recorded.";
    msg.classList.add("ok");
    form.reset();
  } catch (err) {
    console.error(err);
    msg.textContent = "Something went wrong, please try again.";
    msg.classList.add("err");
  } finally {
    btn.disabled = false;
    btn.textContent = "Submit";
  }
});

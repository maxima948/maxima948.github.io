// On submit: encrypts the data in the browser, then writes it directly to the
// private repo as a new file via the GitHub Contents API. No intermediary server.
// Even if the GitHub token in config.js is extracted, the attacker only sees
// ciphertext — decryption requires the private key, which never leaves the
// administrator's machine.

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

async function writeToPrivateRepo(encryptedPayload) {
  const path = `data/${Date.now()}-${crypto.randomUUID()}.json`;
  const url = `https://api.github.com/repos/${CONFIG.GITHUB_OWNER}/${CONFIG.GITHUB_REPO}/contents/${path}`;

  const contentB64 = btoa(unescape(encodeURIComponent(JSON.stringify(encryptedPayload))));

  const res = await fetch(url, {
    method: "PUT",
    headers: {
      Authorization: `Bearer ${CONFIG.GITHUB_TOKEN}`,
      Accept: "application/vnd.github+json",
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      message: "new preference submission",
      content: contentB64,
      branch: CONFIG.GITHUB_BRANCH,
    }),
  });

  if (!res.ok) {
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

    await writeToPrivateRepo(encrypted);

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

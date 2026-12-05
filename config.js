// ====== SETTINGS ======
 
// time the site is published. Never paste the real token here directly.

const CONFIG = {
  // The PRIVATE repo the data will be written to.
  GITHUB_OWNER: "alexa948",   // the SEPARATE account that owns the private repo
  GITHUB_REPO: "team",    // name of your private repo
  GITHUB_BRANCH: "main",

  // Placeholder — replaced automatically at deploy time with the secret
  // named DATA_REPO_TOKEN. Do not edit this line by hand.
  GITHUB_TOKEN: "__GITHUB_TOKEN__",

  // Base64 body of the RSA public key generated for this project
  // (see admin/public_b64.txt). Only encrypts — cannot decrypt anything.
  RSA_PUBLIC_KEY_B64: "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxQHnsmL6DVJkVdHHHCKUUn+aFJmOilxozJNFkTzEbYN+NpIEHI+VSEIYJQ6Ql6E/q5xrJ4CeXI91Y1F9kEsTwgdNAYDpUia66S7qwhNZkHElVd+NUC7Jhlx8KT/B6kMvbPVcVqhIxKrnBgdqs/eIMziR+ZGh/TVVEZXQOd43z+/B/ZwI0llDH8LLOINtRpC3nyAbERda8Xh+htbnKnnHaut+oCQdU6n/S7wTtkpXsu7a3j6KqMN4/gYhNCo3YthCJ73fT+nfpYEY5Pqe3q4itBFY5TvoM+P5iBiZdX1Maa25Xcuwn+ahYjSMrhvDdj5jyA1rsaBCXQhwLc7EBCmYiQIDAQAB",
};

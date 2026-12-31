(function () {
  "use strict";

  var USERS_KEY = "game_users_v1";
  var SESSION_KEY = "game_session_v1";
  var memoryUsers = null;
  var memorySession = null;
  var storageAvailable = true;

  function readStorage(key) {
    if (!storageAvailable) return key === USERS_KEY ? memoryUsers : memorySession;
    try {
      return window.localStorage.getItem(key);
    } catch (_error) {
      storageAvailable = false;
      return key === USERS_KEY ? memoryUsers : memorySession;
    }
  }

  function writeStorage(key, value) {
    if (!storageAvailable) {
      if (key === USERS_KEY) memoryUsers = value;
      if (key === SESSION_KEY) memorySession = value;
      return;
    }
    try {
      if (value === null) {
        window.localStorage.removeItem(key);
      } else {
        window.localStorage.setItem(key, value);
      }
    } catch (_error) {
      storageAvailable = false;
      if (key === USERS_KEY) memoryUsers = value;
      if (key === SESSION_KEY) memorySession = value;
    }
  }

  function loadUsers() {
    var raw = readStorage(USERS_KEY);
    if (raw == null) return {};
    if (typeof raw === "object") return raw;
    try {
      var parsed = JSON.parse(raw);
      return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
    } catch (_error) {
      return {};
    }
  }

  function persistUsers(users) {
    memoryUsers = users;
    writeStorage(USERS_KEY, JSON.stringify(users));
  }

  function loadSession() {
    var raw = readStorage(SESSION_KEY);
    if (raw == null) return null;
    if (typeof raw === "object") return raw;
    try {
      var parsed = JSON.parse(raw);
      return parsed && typeof parsed.username === "string" ? parsed.username : null;
    } catch (_error) {
      return null;
    }
  }

  function persistSession(username) {
    var value = username === null ? null : JSON.stringify({ username: username });
    memorySession = value;
    writeStorage(SESSION_KEY, value);
  }

  function normalizeUsername(username) {
    if (typeof username !== "string") throw new Error("Username is required.");
    var normalized = username.trim();
    if (!normalized) throw new Error("Username is required.");
    if (normalized.length > 64) throw new Error("Username must be 64 characters or fewer.");
    return normalized;
  }

  function validatePassword(password) {
    if (typeof password !== "string" || !password) throw new Error("Password is required.");
  }

  function bytesToHex(bytes) {
    var result = "";
    for (var i = 0; i < bytes.length; i++) {
      result += ("0" + bytes[i].toString(16)).slice(-2);
    }
    return result;
  }

  function hexToBytes(hex) {
    var bytes = new Uint8Array(hex.length / 2);
    for (var i = 0; i < bytes.length; i++) {
      bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
    }
    return bytes;
  }

  function randomHex(lengthBytes) {
    var bytes = new Uint8Array(lengthBytes);
    if (window.crypto && typeof window.crypto.getRandomValues === "function") {
      window.crypto.getRandomValues(bytes);
    } else {
      for (var i = 0; i < bytes.length; i++) {
        bytes[i] = Math.floor(Math.random() * 256);
      }
    }
    return bytesToHex(bytes);
  }

  function sha256Fallback(text) {
    var encoder = new TextEncoder();
    var data = encoder.encode(text);
    var rightRotate = function (value, amount) {
      return (value >>> amount) | (value << (32 - amount));
    };
    var words = [
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
      0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
      0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
      0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
      0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
      0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
      0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
      0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
      0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ];
    var bitLength = data.length * 8;
    var paddedLength = Math.ceil((data.length + 9) / 64) * 64;
    var bytes = new Uint8Array(paddedLength);
    bytes.set(data);
    bytes[data.length] = 0x80;
    var view = new DataView(bytes.buffer);
    view.setUint32(paddedLength - 4, bitLength >>> 0);
    view.setUint32(paddedLength - 8, Math.floor(bitLength / 0x100000000));
    var hash = [
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19, 0x6ab9cb09
    ];
    hash.pop();
    hash = hash.slice();

    for (var offset = 0; offset < paddedLength; offset += 64) {
      var w = new Uint32Array(64);
      for (var i = 0; i < 16; i++) w[i] = view.getUint32(offset + i * 4);
      for (i = 16; i < 64; i++) {
        var s0 = rightRotate(w[i - 15], 7) ^ rightRotate(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        var s1 = rightRotate(w[i - 2], 17) ^ rightRotate(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      var a = hash[0], b = hash[1], c = hash[2], d = hash[3];
      var e = hash[4], f = hash[5], g = hash[6], h = hash[7];
      for (i = 0; i < 64; i++) {
        var S1 = rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25);
        var ch = (e & f) ^ (~e & g);
        var temp1 = (h + S1 + ch + words[i] + w[i]) >>> 0;
        var S0 = rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22);
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var temp2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + temp1) >>> 0;
        d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
      }
      hash[0] = (hash[0] + a) >>> 0; hash[1] = (hash[1] + b) >>> 0;
      hash[2] = (hash[2] + c) >>> 0; hash[3] = (hash[3] + d) >>> 0;
      hash[4] = (hash[4] + e) >>> 0; hash[5] = (hash[5] + f) >>> 0;
      hash[6] = (hash[6] + g) >>> 0; hash[7] = (hash[7] + h) >>> 0;
    }

    var out = "";
    for (i = 0; i < 8; i++) out += ("00000000" + hash[i].toString(16)).slice(-8);
    return out;
  }

  async function hashPassword(password, saltHex) {
    var input = saltHex + ":" + password;
    if (window.crypto && window.crypto.subtle && typeof window.crypto.subtle.digest === "function") {
      try {
        var encoder = new TextEncoder();
        var digest = await window.crypto.subtle.digest("SHA-256", encoder.encode(input));
        return bytesToHex(new Uint8Array(digest));
      } catch (_error) {
        return sha256Fallback(input);
      }
    }
    return sha256Fallback(input);
  }

  function publicUser(account) {
    return account ? { username: account.username, saveData: account.saveData } : null;
  }

  function getCurrentAccount() {
    var username = loadSession();
    if (!username) return null;
    var account = loadUsers()[username];
    if (!account) {
      persistSession(null);
      return null;
    }
    return account;
  }

  function signUp(username, password) {
    return (async function () {
      username = normalizeUsername(username);
      validatePassword(password);
      var users = loadUsers();
      if (Object.prototype.hasOwnProperty.call(users, username)) {
        throw new Error("That username is already taken.");
      }
      var salt = randomHex(16);
      var passwordHash = await hashPassword(password, salt);
      users[username] = {
        username: username,
        salt: salt,
        passwordHash: passwordHash,
        saveData: null
      };
      persistUsers(users);
      persistSession(username);
      return publicUser(users[username]);
    })();
  }

  function logIn(username, password) {
    return (async function () {
      username = normalizeUsername(username);
      validatePassword(password);
      var account = loadUsers()[username];
      if (!account) throw new Error("Invalid username or password.");
      var passwordHash = await hashPassword(password, account.salt);
      if (passwordHash !== account.passwordHash) throw new Error("Invalid username or password.");
      persistSession(username);
      return publicUser(account);
    })();
  }

  function logOut() {
    return Promise.resolve().then(function () {
      persistSession(null);
      return null;
    });
  }

  function getCurrentUser() {
    return publicUser(getCurrentAccount());
  }

  function saveData(data) {
    return Promise.resolve().then(function () {
      var account = getCurrentAccount();
      if (!account) throw new Error("You must be logged in to save data.");
      try {
        var serialized = JSON.stringify(data);
        if (serialized === undefined) throw new Error();
      } catch (_error) {
        throw new Error("Save data must be JSON-serializable.");
      }
      account.saveData = data;
      var users = loadUsers();
      users[account.username] = account;
      persistUsers(users);
      return publicUser(account);
    });
  }

  function utf8ToBase64(text) {
    var bytes = new TextEncoder().encode(text);
    var binary = "";
    for (var i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary);
  }

  function base64ToUtf8(code) {
    var binary;
    try {
      binary = atob(code);
    } catch (_error) {
      throw new Error("Invalid account code.");
    }
    var bytes = new Uint8Array(binary.length);
    for (var i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    try {
      return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch (_error) {
      throw new Error("Invalid account code.");
    }
  }

  function exportAccountCode(username) {
    var hasUsername = arguments.length > 0;
    return Promise.resolve().then(function () {
      var account;
      if (hasUsername) {
        if (typeof username !== "string") throw new Error("Username is required.");
        account = loadUsers()[normalizeUsername(username)];
      } else {
        account = getCurrentAccount();
      }
      if (!account) throw new Error(hasUsername ? "Account not found." : "You must be logged in to export an account.");
      var record = {
        username: account.username,
        salt: account.salt,
        passwordHash: account.passwordHash,
        saveData: account.saveData
      };
      try {
        return utf8ToBase64(JSON.stringify(record));
      } catch (_error) {
        throw new Error("Could not export account.");
      }
    });
  }

  function validateAccountRecord(record) {
    if (!record || typeof record !== "object" || Array.isArray(record)) {
      throw new Error("Invalid account code.");
    }
    if (typeof record.username !== "string" || !record.username.trim() || record.username.length > 64) {
      throw new Error("Invalid account code: username is invalid.");
    }
    if (typeof record.salt !== "string" || !/^[0-9a-f]{32}$/i.test(record.salt)) {
      throw new Error("Invalid account code: salt is invalid.");
    }
    if (typeof record.passwordHash !== "string" || !/^[0-9a-f]{64}$/i.test(record.passwordHash)) {
      throw new Error("Invalid account code: password hash is invalid.");
    }
    if (!Object.prototype.hasOwnProperty.call(record, "saveData")) {
      throw new Error("Invalid account code: save data is missing.");
    }
  }

  function importAccountCode(code) {
    return Promise.resolve().then(function () {
      if (typeof code !== "string" || !code.trim()) throw new Error("Invalid account code.");
      var json = base64ToUtf8(code);
      var record;
      try {
        record = JSON.parse(json);
      } catch (_error) {
        throw new Error("Invalid account code.");
      }
      validateAccountRecord(record);
      var username = normalizeUsername(record.username);
      var account = {
        username: username,
        salt: record.salt.toLowerCase(),
        passwordHash: record.passwordHash.toLowerCase(),
        saveData: record.saveData
      };
      var users = loadUsers();
      users[username] = account;
      persistUsers(users);
      persistSession(username);
      return publicUser(account);
    });
  }

  window.GameAuth = {
    signUp: signUp,
    logIn: logIn,
    logOut: logOut,
    getCurrentUser: getCurrentUser,
    saveData: saveData,
    exportAccountCode: exportAccountCode,
    importAccountCode: importAccountCode
  };
})();

(() => {
  "use strict";

  const $ = id => document.getElementById(id);
  const DB_NAME = "loom-profile-files";
  const STORE_NAME = "handles";
  const HANDLE_KEY = "loom-save";
  const DEFAULT_PROFILE = {
    pfp: "",
    settings: {},
    wallpaper: "",
    accentColors: { primary: "#70a1ff", secondary: "#a55eea" },
    recentlyPlayed: [],
    favoritedGames: []
  };

  let profile = structuredClone(DEFAULT_PROFILE);
  let saveHandle = null;
  let saving = false;
  let lastFileText = "";

  function dedupe(values, limit) {
    const seen = new Set();
    const out = [];
    for (const value of Array.isArray(values) ? values : []) {
      if (typeof value !== "string" || !value || seen.has(value)) continue;
      seen.add(value);
      out.push(value);
      if (limit && out.length >= limit) break;
    }
    return out;
  }

  function snapshotSettings() {
    const settings = {};
    for (let i = 0; i < localStorage.length; i++) {
      const key = localStorage.key(i);
      if (!key || (!key.startsWith("loom_") && !key.startsWith("taro_"))) continue;
      const value = localStorage.getItem(key);
      try { settings[key] = JSON.parse(value); } catch (_) { settings[key] = value; }
    }
    return settings;
  }

  function getAccentColors() {
    const style = getComputedStyle(document.documentElement);
    return {
      primary: style.getPropertyValue("--accent-color").trim() || DEFAULT_PROFILE.accentColors.primary,
      secondary: style.getPropertyValue("--accent-secondary").trim() || DEFAULT_PROFILE.accentColors.secondary
    };
  }

  function normalizeProfile(data) {
    return {
      pfp: typeof data?.pfp === "string" ? data.pfp : "",
      settings: data?.settings && typeof data.settings === "object" && !Array.isArray(data.settings) ? data.settings : {},
      wallpaper: typeof data?.wallpaper === "string" ? data.wallpaper : "",
      accentColors: {
        primary: typeof data?.accentColors?.primary === "string" ? data.accentColors.primary : DEFAULT_PROFILE.accentColors.primary,
        secondary: typeof data?.accentColors?.secondary === "string" ? data.accentColors.secondary : DEFAULT_PROFILE.accentColors.secondary
      },
      recentlyPlayed: dedupe(data?.recentlyPlayed, 20),
      favoritedGames: dedupe(data?.favoritedGames)
    };
  }

  function setPfp(value) {
    for (const id of ["account-avatar-image", "account-avatar-button-img"]) {
      const image = $(id);
      if (!image) continue;
      if (value) image.src = value;
      else image.removeAttribute("src");
    }
    $("account-avatar-preview")?.classList.toggle("has-image", Boolean(value));
    $("cog-btn")?.classList.toggle("has-account-avatar", Boolean(value));
  }

  function applyWallpaper(value) {
    if (!value) document.body.style.backgroundImage = "";
    else if (value.includes("gradient(")) document.body.style.backgroundImage = value;
    else document.body.style.backgroundImage = `url("${value}")`;
  }

  function applyProfile(data) {
    profile = normalizeProfile(data);
    Object.entries(profile.settings).forEach(([key, value]) => {
      if (key) localStorage.setItem(key, typeof value === "string" ? value : JSON.stringify(value));
    });
    if (profile.pfp) localStorage.setItem("loom_account_avatar", profile.pfp);
    if (profile.wallpaper) localStorage.setItem("loom_bg_url", profile.wallpaper);
    localStorage.setItem("loom_favorites", JSON.stringify(profile.favoritedGames));
    localStorage.setItem("loom_recent_played", JSON.stringify(profile.recentlyPlayed));
    setPfp(profile.pfp);
    applyWallpaper(profile.wallpaper);
    document.documentElement.style.setProperty("--accent-color", profile.accentColors.primary);
    document.documentElement.style.setProperty("--accent-secondary", profile.accentColors.secondary);
  }

  function syncProfileFromSite() {
    let favorites = [];
    let recent = [];
    try { favorites = JSON.parse(localStorage.getItem("loom_favorites") || "[]"); } catch (_) {}
    try { recent = JSON.parse(localStorage.getItem("loom_recent_played") || "[]"); } catch (_) {}
    profile = normalizeProfile({
      pfp: localStorage.getItem("loom_account_avatar") || profile.pfp,
      settings: snapshotSettings(),
      wallpaper: localStorage.getItem("loom_bg_url") || "",
      accentColors: getAccentColors(),
      recentlyPlayed: recent,
      favoritedGames: favorites
    });
  }

  function setStatus(message) {
    const status = $("loom-profile-status");
    if (status) status.textContent = message;
  }

  function openHandleDatabase() {
    return new Promise((resolve, reject) => {
      const request = indexedDB.open(DB_NAME, 1);
      request.onupgradeneeded = () => request.result.createObjectStore(STORE_NAME);
      request.onerror = () => reject(request.error);
      request.onsuccess = () => resolve(request.result);
    });
  }

  async function loadSavedHandle() {
    const db = await openHandleDatabase();
    return new Promise((resolve, reject) => {
      const request = db.transaction(STORE_NAME, "readonly").objectStore(STORE_NAME).get(HANDLE_KEY);
      request.onsuccess = () => resolve(request.result || null);
      request.onerror = () => reject(request.error);
    });
  }

  async function saveSavedHandle(handle) {
    const db = await openHandleDatabase();
    return new Promise((resolve, reject) => {
      const transaction = db.transaction(STORE_NAME, "readwrite");
      transaction.objectStore(STORE_NAME).put(handle, HANDLE_KEY);
      transaction.oncomplete = () => resolve();
      transaction.onerror = () => reject(transaction.error);
    });
  }

  async function ensureWritePermission(handle) {
    if (!handle) return false;
    if (await handle.queryPermission({ mode: "readwrite" }) === "granted") return true;
    return await handle.requestPermission({ mode: "readwrite" }) === "granted";
  }

  async function persistToFile() {
    if (!saveHandle || saving) return;
    if (!await ensureWritePermission(saveHandle)) return;
    saving = true;
    try {
      syncProfileFromSite();
      const text = JSON.stringify({ app: "Loom", version: 1, updatedAt: Date.now(), profile }, null, 2);
      const writable = await saveHandle.createWritable();
      await writable.write(text);
      await writable.close();
      lastFileText = text;
      try { await GameAuth.saveData(profile); } catch (_) {}
      setStatus("Loom save file updated.");
    } catch (_) {
      setStatus("Could not update the Loom save file.");
    } finally {
      saving = false;
    }
  }

  async function chooseSaveFile() {
    if (!window.showSaveFilePicker) {
      setStatus("This browser cannot connect a local Loom JSON file.");
      return;
    }
    try {
      saveHandle = await window.showSaveFilePicker({
        suggestedName: "Loom-save-backup-info.json",
        types: [{ description: "Loom JSON profile", accept: { "application/json": [".json"] } }]
      });
      await saveSavedHandle(saveHandle);
      await persistToFile();
      setStatus("Loom save file connected.");
    } catch (error) {
      if (error?.name !== "AbortError") setStatus(error.message || "Could not connect the Loom save file.");
    }
  }

  async function readLinkedFile() {
    if (!saveHandle || saving) return;
    if (!await ensureWritePermission(saveHandle)) return;
    try {
      const file = await saveHandle.getFile();
      const text = await file.text();
      if (!text || text === lastFileText) return;
      const backup = JSON.parse(text);
      if (backup.profile) {
        lastFileText = text;
        applyProfile(backup.profile);
        try { await GameAuth.saveData(profile); } catch (_) {}
        setStatus("Loom save file restored.");
      }
    } catch (_) {}
  }

  function compressImage(file, maxSize) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onerror = () => reject(new Error("Could not read image"));
      reader.onload = () => {
        const image = new Image();
        image.onerror = () => reject(new Error("Unsupported image"));
        image.onload = () => {
          const scale = Math.min(1, maxSize / image.naturalWidth, maxSize / image.naturalHeight);
          const canvas = document.createElement("canvas");
          canvas.width = Math.max(1, Math.round(image.naturalWidth * scale));
          canvas.height = Math.max(1, Math.round(image.naturalHeight * scale));
          const context = canvas.getContext("2d");
          if (!context) return reject(new Error("Canvas unavailable"));
          context.drawImage(image, 0, 0, canvas.width, canvas.height);
          let dataUrl = canvas.toDataURL("image/webp", 0.75);
          if (!dataUrl.startsWith("data:image/webp")) dataUrl = canvas.toDataURL("image/jpeg", 0.75);
          resolve(dataUrl);
        };
        image.src = String(reader.result || "");
      };
      reader.readAsDataURL(file);
    });
  }

  function base64UrlEncode(text) {
    return btoa(unescape(encodeURIComponent(text))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function base64UrlDecode(text) {
    const base64 = text.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(text.length / 4) * 4, "=");
    return decodeURIComponent(escape(atob(base64)));
  }

  function createAuthPanel() {
    const backup = $("settings-backup");
    if (!backup || $("loom-profile-panel")) return;
    const panel = document.createElement("div");
    panel.id = "loom-profile-panel";
    panel.className = "setting-item";
    panel.style.cssText = "display:grid;gap:.5rem;margin-top:.75rem";
    panel.innerHTML = `
      <strong>Loom account & sync</strong>
      <input id="loom-auth-username" class="search-input" placeholder="Username" autocomplete="username">
      <input id="loom-auth-password" class="search-input" type="password" placeholder="Password" autocomplete="current-password">
      <div style="display:flex;flex-wrap:wrap;gap:.5rem">
        <button type="button" class="btn" id="loom-auth-signup">Sign up</button>
        <button type="button" class="btn" id="loom-auth-login">Log in</button>
        <button type="button" class="btn btn-secondary" id="loom-auth-logout">Log out</button>
      </div>
      <button type="button" class="btn" id="loom-connect-file">Connect Loom save file</button>
      <small id="loom-profile-status" style="min-height:1em"></small>`;
    backup.appendChild(panel);

    $("loom-auth-signup").addEventListener("click", async () => {
      try {
        syncProfileFromSite();
        const user = await GameAuth.signUp($("loom-auth-username").value, $("loom-auth-password").value);
        await GameAuth.saveData(profile);
        setStatus(`Signed up as ${user.username}.`);
        await persistToFile();
      } catch (error) { setStatus(error.message); }
    });
    $("loom-auth-login").addEventListener("click", async () => {
      try {
        const user = await GameAuth.logIn($("loom-auth-username").value, $("loom-auth-password").value);
        applyProfile(user.saveData || DEFAULT_PROFILE);
        setStatus(`Logged in as ${user.username}.`);
        await persistToFile();
      } catch (error) { setStatus(error.message); }
    });
    $("loom-auth-logout").addEventListener("click", async () => {
      await GameAuth.logOut();
      setStatus("Logged out.");
    });
    $("loom-connect-file").addEventListener("click", chooseSaveFile);
  }

  function createSyncSection() {
    const drawer = $("settings-drawer");
    if (!drawer || $("settings-sync")) return;

    const jumpNav = drawer.querySelector(".settings-jump-nav");
    if (jumpNav) {
      const syncJump = document.createElement("button");
      syncJump.type = "button";
      syncJump.className = "settings-jump-btn";
      syncJump.dataset.settingsTarget = "settings-sync";
      syncJump.textContent = "Sync Code";
      jumpNav.appendChild(syncJump);
    }

    const section = document.createElement("section");
    section.id = "settings-sync";
    section.className = "setting-group";
    section.dataset.settingsSection = "";
    section.hidden = true;
    section.setAttribute("aria-labelledby", "settings-sync-title");
    section.innerHTML = `
      <h3 class="setting-group-title" id="settings-sync-title">Portable Sync Code</h3>
      <p class="setting-group-desc">Copy or paste a Loom profile snapshot.</p>
      <label class="setting-item" for="loom-sync-code" style="display:grid;gap:.5rem">
        <textarea id="loom-sync-code" class="search-input" rows="5" placeholder="Paste a Portable Sync Code here"></textarea>
      </label>
      <div style="display:flex;flex-wrap:wrap;gap:.5rem;margin-top:.75rem">
        <button type="button" class="btn" id="loom-export-code">Copy Sync Code</button>
        <button type="button" class="btn btn-secondary" id="loom-import-code">Paste Sync Code</button>
      </div>
      <small id="loom-sync-status" style="display:block;min-height:1em;margin-top:.75rem"></small>`;

    const content = drawer.querySelector(".settings-content") || drawer;
    content.appendChild(section);

    $("loom-export-code").addEventListener("click", async () => {
      try {
        syncProfileFromSite();
        await GameAuth.saveData(profile);
        const code = await GameAuth.exportAccountCode();
        const safeCode = base64UrlEncode(code);
        $("loom-sync-code").value = safeCode;
        history.replaceState(null, "", "#sync=" + encodeURIComponent(safeCode));
        try { await navigator.clipboard.writeText(safeCode); } catch (_) {}
        $("loom-sync-status").textContent = "Sync Code copied.";
      } catch (error) {
        $("loom-sync-status").textContent = error.message || "Could not copy the Sync Code.";
      }
    });

    $("loom-import-code").addEventListener("click", async () => {
      try {
        const safeCode = ($("loom-sync-code").value || "").trim();
        if (!safeCode) {
          try { $("loom-sync-code").value = await navigator.clipboard.readText(); }
          catch (_) { throw new Error("Paste a Sync Code first."); }
        }
        const code = base64UrlDecode($("loom-sync-code").value.trim());
        const user = await GameAuth.importAccountCode(code);
        applyProfile(user.saveData || DEFAULT_PROFILE);
        $("loom-sync-status").textContent = `Imported ${user.username}.`;
        await persistToFile();
      } catch (error) {
        $("loom-sync-status").textContent = error.message || "Could not import the Sync Code.";
      }
    });

    syncJump.addEventListener("click", () => {
      drawer.querySelectorAll("[data-settings-section]").forEach(group => {
        group.hidden = group !== section;
      });
      drawer.querySelectorAll(".settings-jump-btn").forEach(button => {
        button.classList.toggle("active", button === syncJump);
      });
      section.hidden = false;
    });
  }

  function createChatSection() {
    const drawer = $("settings-drawer");
    if (!drawer || $("settings-chat") || typeof window.mqtt === "undefined") return;

    const jumpNav = drawer.querySelector(".settings-jump-nav");
    let chatJump = null;
    if (jumpNav) {
      chatJump = document.createElement("button");
      chatJump.type = "button";
      chatJump.className = "settings-jump-btn";
      chatJump.dataset.settingsTarget = "settings-chat";
      chatJump.textContent = "Chat";
      jumpNav.appendChild(chatJump);
    }

    const section = document.createElement("section");
    section.id = "settings-chat";
    section.className = "setting-group";
    section.dataset.settingsSection = "";
    section.hidden = true;
    section.setAttribute("aria-labelledby", "settings-chat-title");
    section.innerHTML = `
      <h3 class="setting-group-title" id="settings-chat-title">Loom Chat</h3>
      <p class="setting-group-desc">Global room or direct messages.</p>
      <div style="display:grid;gap:.65rem">
        <label>Chat mode
          <select id="loom-chat-mode" class="search-input">
            <option value="global">Everyone</option>
            <option value="dm">Direct message</option>
          </select>
        </label>
        <label>DM username
          <input id="loom-chat-dm-user" class="search-input" autocomplete="off" placeholder="Username">
        </label>
        <label>DM key
          <input id="loom-chat-dm-key" class="search-input" type="password" autocomplete="off" placeholder="Shared key for private DMs">
        </label>
        <div id="loom-chat-log" style="height:220px;overflow:auto;border:1px solid var(--appearance-border);border-radius:8px;padding:.65rem"></div>
        <label>Message
          <textarea id="loom-chat-message" class="search-input" rows="3" placeholder="Type a message"></textarea>
        </label>
        <button type="button" class="btn" id="loom-chat-send">Send</button>
        <small id="loom-chat-status" style="min-height:1em"></small>
      </div>`;

    const content = drawer.querySelector(".settings-content") || drawer;
    content.appendChild(section);

    if (chatJump) {
      chatJump.addEventListener("click", () => {
        drawer.querySelectorAll("[data-settings-section]").forEach(group => {
          group.hidden = group !== section;
        });
        drawer.querySelectorAll(".settings-jump-btn").forEach(button => {
          button.classList.toggle("active", button === chatJump);
        });
        section.hidden = false;
      });
    }

    const mode = $("loom-chat-mode");
    const dmUser = $("loom-chat-dm-user");
    const dmKey = $("loom-chat-dm-key");
    const messageInput = $("loom-chat-message");
    const status = $("loom-chat-status");
    const log = $("loom-chat-log");

    const current = GameAuth.getCurrentUser();
    const username = current?.username || "Guest" + Math.floor(Math.random() * 10000);
    const brokerUrl = "wss://broker.emqx.io:8084/mqtt";
    const globalTopic = "loom/chat/v1/global";
    const dmWildcard = "loom/chat/v1/dm/+/+";
    let chatClient = null;

    mode.value = localStorage.getItem("loom_chat_mode") || "global";
    dmUser.value = localStorage.getItem("loom_chat_dm_user") || "";

    let history = [];
    try { history = JSON.parse(localStorage.getItem("loom_chat_history") || "[]"); } catch (_) {}

    function renderMessage(item) {
      const line = document.createElement("div");
      line.style.cssText = "padding:.35rem 0;border-bottom:1px solid rgba(128,128,128,.15)";
      const name = document.createElement("strong");
      name.textContent = item.sender + ": ";
      const text = document.createTextNode(item.text);
      line.append(name, text);
      log.appendChild(line);
      log.scrollTop = log.scrollHeight;
    }

    history.forEach(renderMessage);

    function saveHistory() {
      localStorage.setItem("loom_chat_history", JSON.stringify(history.slice(-100)));
      syncProfileFromSite();
      void persistToFile();
    }

    function addMessage(sender, text) {
      const item = { sender, text, time: Date.now() };
      history.push(item);
      if (history.length > 100) history.shift();
      renderMessage(item);
      saveHistory();
    }

    async function deriveDmKey(secret, sender, recipient) {
      const pair = [sender, recipient].sort().join(":");
      const material = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), "PBKDF2", false, ["deriveKey"]);
      return crypto.subtle.deriveKey(
        { name: "PBKDF2", salt: new TextEncoder().encode("loom-dm:" + pair), iterations: 100000, hash: "SHA-256" },
        material,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"]
      );
    }

    async function encryptDm(secret, sender, recipient, text) {
      const key = await deriveDmKey(secret, sender, recipient);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const encrypted = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv }, key,
        new TextEncoder().encode(text)
      );
      const bytesToBase64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)));
      return { iv: bytesToBase64(iv), ciphertext: bytesToBase64(encrypted) };
    }

    async function decryptDm(secret, sender, recipient, packet) {
      const key = await deriveDmKey(secret, sender, recipient);
      const base64ToBytes = value => Uint8Array.from(atob(value), character => character.charCodeAt(0));
      const decrypted = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: base64ToBytes(packet.iv) },
        key,
        base64ToBytes(packet.ciphertext)
      );
      return new TextDecoder().decode(decrypted);
    }

    if (window.mqtt?.connect) {
      chatClient = mqtt.connect(brokerUrl, {
        clientId: "loom-" + Math.random().toString(16).slice(2),
        clean: true,
        reconnectPeriod: 2000,
        connectTimeout: 5000
      });

      chatClient.on("connect", () => {
        chatClient.subscribe(globalTopic, { qos: 1 });
        chatClient.subscribe(dmWildcard, { qos: 1 });
        status.textContent = "Connected to Loom chat.";
      });

      chatClient.on("reconnect", () => { status.textContent = "Reconnecting..."; });
      chatClient.on("error", () => { status.textContent = "Chat connection failed."; });

      chatClient.on("message", async (topic, payload) => {
        try {
          const packet = JSON.parse(payload.toString());
          if (topic === globalTopic && packet.type === "global") {
            addMessage(packet.sender, packet.text);
            return;
          }
          if (packet.type !== "dm") return;
          if (packet.sender !== username && packet.recipient !== username) return;
          if (mode.value === "dm") {
            const target = dmUser.value.trim();
            if (packet.sender !== username && packet.sender !== target) return;
            if (packet.recipient !== username && packet.recipient !== target) return;
          }
          if (!packet.encrypted) {
            addMessage(packet.sender + " -> " + packet.recipient, packet.text);
          } else if (dmKey.value) {
            const text = await decryptDm(dmKey.value, packet.sender, packet.recipient, packet);
            addMessage(packet.sender + " -> " + packet.recipient, text);
          }
        } catch (_) {}
      });
    } else {
      status.textContent = "MQTT chat library unavailable.";
    }

    mode.addEventListener("change", () => {
      localStorage.setItem("loom_chat_mode", mode.value);
      syncProfileFromSite();
    });
    dmUser.addEventListener("change", () => {
      localStorage.setItem("loom_chat_dm_user", dmUser.value.trim());
      syncProfileFromSite();
    });

    $("loom-chat-send").addEventListener("click", async () => {
      const text = messageInput.value.trim();
      if (!text || !chatClient?.connected) {
        status.textContent = text ? "Chat is not connected." : "Type a message first.";
        return;
      }
      try {
        if (mode.value === "global") {
          chatClient.publish(globalTopic, JSON.stringify({
            type: "global", sender: username, text, time: Date.now()
          }), { qos: 1 });
          addMessage(username, text);
        } else {
          const recipient = dmUser.value.trim();
          if (!recipient) {
            status.textContent = "Enter a DM username.";
            return;
          }
          if (!dmKey.value) {
            chatClient.publish("loom/chat/v1/dm/" + encodeURIComponent(username) + "/" + encodeURIComponent(recipient), JSON.stringify({
              type: "dm", sender: username, recipient, text, encrypted: false, time: Date.now()
            }), { qos: 1 });
            addMessage(username + " -> " + recipient, text);
          } else {
            const encrypted = await encryptDm(dmKey.value, username, recipient, text);
            chatClient.publish("loom/chat/v1/dm/" + encodeURIComponent(username) + "/" + encodeURIComponent(recipient), JSON.stringify({
              type: "dm", sender: username, recipient, encrypted: true, time: Date.now(), ...encrypted
            }), { qos: 1 });
            addMessage(username + " -> " + recipient, text);
          }
        }
        messageInput.value = "";
      } catch (_) {
        status.textContent = "Could not send the message.";
      }
    });

    messageInput.addEventListener("keydown", event => {
      if (event.key === "Enter" && !event.shiftKey) {
        event.preventDefault();
        $("loom-chat-send").click();
      }
    });
  }

  async function restoreSavedHandle() {
    try {
      saveHandle = await loadSavedHandle();
      if (saveHandle) await readLinkedFile();
    } catch (_) {}
  }

  async function importHashSyncCode() {
    const match = location.hash.match(/^#sync=(.+)$/);
    if (!match) return;
    try {
      const code = base64UrlDecode(decodeURIComponent(match[1]));
      const user = await GameAuth.importAccountCode(code);
      applyProfile(user.saveData || DEFAULT_PROFILE);
      setStatus(`Synced ${user.username}.`);
      await persistToFile();
    } catch (error) { setStatus(error.message || "Could not import link Sync Code."); }
  }

  $("account-avatar-input")?.addEventListener("change", async event => {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;
    try {
      const dataUrl = await compressImage(file, 128);
      profile.pfp = dataUrl;
      localStorage.setItem("loom_account_avatar", dataUrl);
      setPfp(dataUrl);
      await persistToFile();
    } catch (_) {}
  });

  for (const id of ["bg-file-input", "account-banner-input"]) {
    $(id)?.addEventListener("change", async event => {
      const file = event.target.files?.[0];
      if (!file) return;
      try {
        const dataUrl = await compressImage(file, 1280);
        profile.wallpaper = dataUrl;
        localStorage.setItem("loom_bg_url", dataUrl);
        applyWallpaper(dataUrl);
        await persistToFile();
      } catch (_) {}
    }, true);
  }

  $("cog-btn")?.addEventListener("click", () => {
    if (!saveHandle) void chooseSaveFile();
  });
  document.querySelectorAll('[data-settings-target="settings-account"], [data-settings-target="settings-backup"]').forEach(button => {
    button.addEventListener("click", () => {
      if (!saveHandle) void chooseSaveFile();
    });
  });

  let saveTimer = null;
  document.addEventListener("change", () => {
    clearTimeout(saveTimer);
    saveTimer = setTimeout(persistToFile, 80);
  }, true);
  document.addEventListener("click", () => {
    clearTimeout(saveTimer);
    saveTimer = setTimeout(persistToFile, 120);
  }, true);

  createAuthPanel();
  createSyncSection();
  createChatSection();

  const current = GameAuth.getCurrentUser();
  if (current?.saveData) applyProfile(current.saveData);
  else {
    let recent = [];
    let favorites = [];
    try { recent = JSON.parse(localStorage.getItem("loom_recent_played") || "[]"); } catch (_) {}
    try { favorites = JSON.parse(localStorage.getItem("loom_favorites") || "[]"); } catch (_) {}
    applyProfile({
      pfp: localStorage.getItem("loom_account_avatar") || "",
      settings: snapshotSettings(),
      wallpaper: localStorage.getItem("loom_bg_url") || "",
      accentColors: getAccentColors(),
      recentlyPlayed: recent,
      favoritedGames: favorites
    });
  }

  restoreSavedHandle();
  importHashSyncCode();
  setInterval(readLinkedFile, 1500);
})();

const API_BASE = "http://127.0.0.1:8000";

const AUTH_ENDPOINTS = {
  login: `${API_BASE}/login`,
  renew: `${API_BASE}/auth/renew`,
};

const TOKEN_RENEW_SECONDS = 240;
const TOKEN_RENEW_EARLY_SECONDS = 30; 

const DEV_FIXED_TOKEN = "test_token_123";

function setStatus(msg) {
  const el = document.getElementById("authStatus");
  if (el) el.textContent = msg;
}

function createModal() {
  if (document.getElementById("errorModal")) return;
  const modal = document.createElement("div");
  modal.id = "errorModal";
  modal.className = "modal";
  modal.innerHTML = `
    <div class="modal-box">
      <div id="modalMessage" class="modal-message"></div>
      <div class="modal-btn">OK</div>
    </div>
  `;
  document.body.appendChild(modal);
  modal.querySelector(".modal-btn").addEventListener("click", () => {
    modal.style.display = "none";
  });
}
function showModal(message) {
  const modal = document.getElementById("errorModal");
  modal.querySelector("#modalMessage").textContent = message;
  modal.style.display = "flex";
}
function createNotificationContainer() {
  if (document.getElementById("notificationContainer")) return;
  const container = document.createElement("div");
  container.id = "notificationContainer";
  document.body.appendChild(container);
}
function showNotification(message, duration = 5000) {
  const container = document.getElementById("notificationContainer");
  const notification = document.createElement("div");
  notification.className = "notification";
  notification.innerHTML = `<div class="notification-message">${message}</div>`;
  container.appendChild(notification);
  setTimeout(() => notification.remove(), duration);
}

let authToken = null;
let renewTimerId = null;

function loadSavedToken() {
  const t = sessionStorage.getItem("authToken");
  authToken = t || null;
  return authToken;
}
function saveToken(token) {
  authToken = token || null;
  if (token) sessionStorage.setItem("authToken", token);
  else sessionStorage.removeItem("authToken");
}
function clearRenewTimer() {
  if (renewTimerId) {
    clearInterval(renewTimerId);
    renewTimerId = null;
  }
}
async function renewToken() {
  if (!authToken) return;
  try {
    const resp = await fetch(AUTH_ENDPOINTS.renew, {
      method: "POST",
      headers: { "Authorization": `Bearer ${authToken}` },
    });
    if (!resp.ok) throw new Error("Token renewal failed (HTTP " + resp.status + ")");
    const data = await resp.json();
    if (!data?.token) throw new Error("No token in renewal response");
    saveToken(data.token);
    setStatus("Authenticated (token renewed)");
  } catch (e) {
    console.error(e);
    logout("Session expired. Please log in again.");
  }
}
function startRenewSchedule() {
  clearRenewTimer();
 
  const intervalMs = TOKEN_RENEW_SECONDS * 1000;
  renewTimerId = setInterval(renewToken, intervalMs);
}

async function login(username, password) {
  try {
    const resp = await fetch(AUTH_ENDPOINTS.login, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ username, password }).toString(),
    });
    if (!resp.ok) throw new Error("Login failed (HTTP " + resp.status + ")");
    const data = await resp.json();
    if (!data?.token) throw new Error("Login response missing token");
    saveToken(data.token);
    setStatus("Authenticated");
    startRenewSchedule();
    showNotification("Logged in successfully.");
    document.getElementById("fetchBtn")?.removeAttribute("disabled");
  } catch (e) {
    showModal("Login error: " + e.message);
  }
}
function logout(message) {
  saveToken(null);
  clearRenewTimer();
  setStatus("Not logged in");
  if (message) showModal(message);
}

document.addEventListener("submit", (e) => e.preventDefault());

async function apiFetch(url, opts = {}) {
  const finalOpts = { ...opts, headers: { ...(opts.headers || {}) } };
  if (authToken) finalOpts.headers["Authorization"] = `Bearer ${authToken}`;
  const resp = await fetch(url, finalOpts);
  if (resp.status === 401) {
    logout("Your session has expired. Please log in again.");
    throw new Error("Unauthorized (401)");
  }
  return resp;
}

let confirmNotificationInstance = null;
let countdownInterval = null;

function revertInput(el, originalValue) {
  if (!el) return;
  const tag = (el.tagName || "").toLowerCase();
  const type = (el.type || "").toLowerCase();
  if (type === "checkbox") el.checked = originalValue === true;
  else if (tag === "select") el.value = String(originalValue ?? "");
  else el.value = originalValue ?? "";
}

function showConfirmNotification(
  key, newValue, onConfirm, onCancel, originalValue, inputElement, isUpload = false
) {
  const container = document.getElementById("notificationContainer");
  if (confirmNotificationInstance) {
    confirmNotificationInstance.remove();
    clearInterval(countdownInterval);
  }
  const message = isUpload ? `Confirm upload of "${key}"?` : `Confirm change for "${key}"?`;
  const notification = document.createElement("div");
  notification.className = "notification confirm-notification";
  notification.innerHTML = `
    <div class="notification-message">${message}</div>
    <div class="timer" style="font-weight: bold; margin-top: 5px;"></div>
    <div style="display: flex; justify-content: space-around; margin-top: 10px;">
        <button class="confirm-btn">Confirm</button>
        <button class="cancel-btn">Cancel</button>
    </div>
  `;
  container.appendChild(notification);
  confirmNotificationInstance = notification;

  const prevDisabled = !!inputElement.disabled;
  inputElement.disabled = true;

  let timeLeft = 30;
  const timerEl = notification.querySelector(".timer");
  timerEl.textContent = `Time left: ${timeLeft}s`;

  clearInterval(countdownInterval);
  countdownInterval = setInterval(() => {
    timeLeft--;
    timerEl.textContent = `Time left: ${timeLeft}s`;
    if (timeLeft <= 0) {
      clearInterval(countdownInterval);
      notification.remove();
      onCancel?.();
      if (!isUpload) { 
          revertInput(inputElement, originalValue);
      }
      inputElement.disabled = prevDisabled;
    }
  }, 1000);

  notification.querySelector(".confirm-btn").onclick = () => {
    clearInterval(countdownInterval);
    notification.remove();
    onConfirm?.(() => { inputElement.disabled = prevDisabled; });
  };
  notification.querySelector(".cancel-btn").onclick = () => {
    clearInterval(countdownInterval);
    notification.remove();
    onCancel?.();
    if (!isUpload) { 
        revertInput(inputElement, originalValue);
    }
    inputElement.disabled = prevDisabled;
  };
}

function validateNumberInput(input, key, min, max, originalValue) {
  const v = Number(input.value);
  if (Number.isNaN(v)) {
    showModal(`Value for "${key}" must be a number`);
    revertInput(input, originalValue);
    return false;
  }
  if ((min !== undefined && v < min) || (max !== undefined && v > max)) {
    let msg = `Value for "${key}" must be`;
    if (min !== undefined && max !== undefined) msg += ` between ${min} and ${max}`;
    else if (min !== undefined) msg += ` ≥ ${min}`; else msg += ` ≤ ${max}`;
    showModal(msg);
    revertInput(input, originalValue);
    return false;
  }
  return true;
}

function buildSelect(options, value) {
  const sel = document.createElement("select");
  let hasSelected = false;
  const want = value !== undefined && value !== null ? String(value) : "";
  (options || []).forEach((opt) => {
    const o = document.createElement("option");
    const optValStr = String(opt.value);
    o.value = optValStr;
    o.textContent = opt.option ?? opt.value ?? "";
    if (!hasSelected && optValStr === want) { o.selected = true; hasSelected = true; }
    sel.appendChild(o);
  });
  return sel;
}

async function sendUploadRequest(key, file, inputElement) {
  if (!file) {
    showModal("Please select a file to upload.");
    return;
  }
  try {
    const response = await apiFetch(`${API_BASE}/upload_start`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ key: String(key), filename: file.name }).toString(),
    });
    if (!response.ok) throw new Error("Server error starting upload.");
    const { confirm_jwt } = await response.json();
    if (!confirm_jwt) throw new Error("No confirm_jwt from server");

    showConfirmNotification(
      key,
      null,
      async (doneEnable) => {
        try {
          const buffer = await file.arrayBuffer();
          const confirmResponse = await apiFetch(`${API_BASE}/upload_confirm`, {
            method: "POST",
            headers: {
              "Content-Type": "application/octet-stream",
              "X-Filename": encodeURIComponent(file.name),
              "X-Confirm-JWT": confirm_jwt,
            },
            body: buffer,
          });
          if (!confirmResponse.ok) throw new Error("Upload confirmation failed (HTTP " + confirmResponse.status + ")");
          showNotification(`File "${file.name}" uploaded successfully.`);
          inputElement.value = '';
        } catch (e) {
          showNotification("Upload failed: " + e.message);
        } finally {
          doneEnable?.();
        }
      },
      () => {
        showNotification(`Upload for "${file.name}" canceled.`);
      },
      null,
      inputElement,
      true
    );
  } catch (e) {
    showNotification("Failed to get upload confirmation token: " + e.message);
    inputElement.disabled = false;
  }
}

async function sendChangeRequest(key, newValue, originalValueRef, inputElement) {
  try {
    const response = await apiFetch(`${API_BASE}/set`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ key: String(key), value: String(newValue) }).toString(),
    });
    if (!response.ok) throw new Error("Server error.");
    const { confirm_jwt } = await response.json();
    if (!confirm_jwt) throw new Error("No confirm_jwt from server");

    showConfirmNotification(
      key,
      newValue,
      async (doneEnable) => {
        try {
          const confirmResponse = await apiFetch(`${API_BASE}/confirm`, {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams({
              jwt: String(confirm_jwt),
            }).toString(),
          });
          if (!confirmResponse.ok) throw new Error("Confirmation failed.");
          showNotification(`Change for "${key}" confirmed successfully.`);

          originalValueRef.value =
            typeof newValue === "boolean" ? !!newValue :
            typeof newValue === "number"  ? Number(newValue) :
                                            newValue;
        } catch (e) {
          showNotification("Confirmation failed: " + e.message);
          revertInput(inputElement, originalValueRef.value);
        } finally {
          doneEnable?.();
        }
      },
      () => {
        showNotification(`Change for "${key}" canceled.`);
        revertInput(inputElement, originalValueRef.value);
      },
      originalValueRef.value,
      inputElement,
      false
    );
  } catch (e) {
    showNotification("Failed to get confirmation token: " + e.message);
    revertInput(inputElement, originalValueRef.value);
  }
}

function renderInput(key, settingObj) {
  const fieldDiv = document.createElement("div");
  fieldDiv.className = "field";
  const label = document.createElement("label");
  label.textContent = key;
  fieldDiv.appendChild(label);

  const { value, readOnly, min, max, options, type } = settingObj;
  const originalValueRef = { value };

  let input;
  let uploadBtn;
  const attachChangeEventListener = (el) => {
    el.addEventListener("change", async () => {
      let newValue = (el.type === "checkbox") ? el.checked : el.value;
      const isTextboxWithBounds = (type === "textbox") && (min !== undefined || max !== undefined);
      if (el.type === "number" || isTextboxWithBounds) {
        if (!validateNumberInput(el, key, min, max, originalValueRef.value)) return;
        newValue = Number(newValue);
      }
      await sendChangeRequest(key, newValue, originalValueRef, el);
    });
  };

  const createUploadButton = (fileInput) => {
    const btn = document.createElement('button');
    btn.textContent = 'Upload';
    btn.className = 'upload-btn';
    btn.addEventListener('click', (e) => {
      e.preventDefault();
      const file = fileInput.files[0];
      if (file) {
        sendUploadRequest(key, file, fileInput);
      } else {
        showModal('Please select a file to upload.');
      }
    });
    return btn;
  };

  if (type) {
    switch (type) {
      case "file":
        input = document.createElement("input");
        input.type = "file";
        input.dataset.key = key;
        const fileWrapper = document.createElement('div');
        fileWrapper.className = 'file-input-wrapper';
        fileWrapper.appendChild(input);
        uploadBtn = createUploadButton(input);
        fileWrapper.appendChild(uploadBtn);
        fieldDiv.appendChild(fileWrapper);
        break;
      case "textarea":
        input = document.createElement("textarea");
        input.value = value ?? "";
        attachChangeEventListener(input);
        fieldDiv.appendChild(input);
        break;
      case "textbox":
        input = document.createElement("input");
        input.type = "text";
        input.value = value ?? "";
        if (min !== undefined || max !== undefined) {
          input.inputMode = "numeric";
          input.pattern = "[0-9]*";
        }
        attachChangeEventListener(input);
        fieldDiv.appendChild(input);
        break;
      case "checkbox":
      case "bool":
        input = document.createElement("input");
        input.type = "checkbox";
        input.checked = value === true;
        attachChangeEventListener(input);
        fieldDiv.appendChild(input);
        break;
      case "number":
        input = document.createElement("input");
        input.type = "number";
        input.value = value ?? "";
        if (min !== undefined) input.min = min;
        if (max !== undefined) input.max = max;
        attachChangeEventListener(input);
        fieldDiv.appendChild(input);
        break;
      case "select":
        input = buildSelect(options || [], value);
        attachChangeEventListener(input);
        fieldDiv.appendChild(input);
        break;
      case "download": {
        const wrap = document.createElement("div");
        wrap.className = "download-wrap";
        const nameEl = document.createElement("div");
        nameEl.className = "download-name";
        nameEl.textContent = value || "";
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "download-btn";
        btn.textContent = "Download";
        btn.addEventListener("click", () => downloadFile(value));
        wrap.appendChild(nameEl);
        wrap.appendChild(btn);
        input = wrap;
        fieldDiv.appendChild(input);
        break;
      }
      default:
        input = document.createElement("input");
        input.type = "text";
        input.value = value ?? "";
        attachChangeEventListener(input);
        fieldDiv.appendChild(input);
    }
  } else {
    if (Array.isArray(options) && options.length > 0) {
      input = buildSelect(options, value);
      attachChangeEventListener(input);
      fieldDiv.appendChild(input);
    } else if (typeof value === "boolean") {
      input = document.createElement("input");
      input.type = "checkbox";
      input.checked = value;
      attachChangeEventListener(input);
      fieldDiv.appendChild(input);
    } else if (typeof value === "number") {
      input = document.createElement("input");
      input.type = "number";
      input.value = value;
      if (min !== undefined) input.min = min;
      if (max !== undefined) input.max = max;
      attachChangeEventListener(input);
      fieldDiv.appendChild(input);
    } else if (typeof value === "string" && value.includes("\n")) {
      input = document.createElement("textarea");
      input.value = value;
      attachChangeEventListener(input);
      fieldDiv.appendChild(input);
    } else {
      input = document.createElement("input");
      input.type = "text";
      input.value = value ?? "";
      attachChangeEventListener(input);
      fieldDiv.appendChild(input);
    }
  }

  if (readOnly) {
    fieldDiv.querySelectorAll('input, select, textarea, button').forEach(el => {
      el.disabled = true;
    });
  }

  return fieldDiv;
}

function createMenuGroup(titleText, level) {
  const group = document.createElement("div");
  group.className = "menu-group level-" + level;
  const header = document.createElement("button");
  header.type = "button";
  header.className = "menu-toggle";
  header.setAttribute("aria-expanded", "false");
  const caret = document.createElement("span");
  caret.className = "caret";
  header.appendChild(caret);
  const title = document.createElement("span");
  title.className = "menu-title";
  title.textContent = titleText;
  header.appendChild(title);
  const children = document.createElement("div");
  children.className = "menu-children";
  children.hidden = true;
  header.addEventListener("click", () => {
    const expanded = header.getAttribute("aria-expanded") === "true";
    header.setAttribute("aria-expanded", String(!expanded));
    children.hidden = expanded;
    group.classList.toggle("open", !expanded);
  });
  group.appendChild(header);
  group.appendChild(children);
  return { group, children };
}

function createLeaf(label) {
  const leaf = document.createElement("div");
  leaf.className = "menu-leaf";
  leaf.textContent = label;
  return leaf;
}

function renderMenuTree(container, nodes, level = 0) {
  if (!Array.isArray(nodes)) return;
  nodes.forEach((node) => {
    if (typeof node === "string") {
      const leaf = createLeaf(node);
      container.appendChild(leaf);
      return;
    }
    const name = node?.name ?? "Item";
    const subMenus = Array.isArray(node?.subMenus) ? node.subMenus : [];
    if (level >= 2 || subMenus.length === 0) {
      const leaf = createLeaf(name);
      container.appendChild(leaf);
    } else {
      const { group, children } = createMenuGroup(name, level);
      container.appendChild(group);
      renderMenuTree(children, subMenus, level + 1);
    }
  });
}

function renderMenu(sidebarEl, menuData) {
  sidebarEl
    .querySelectorAll(".submenu, .menu-group, .menu-leaf")
    .forEach((e) => e.remove());
  const root = document.createElement("div");
  root.className = "submenu";
  sidebarEl.appendChild(root);
  renderMenuTree(root, menuData, 0);
}

async function fetchFiles() {
  const filesList = document.getElementById("filesList");
  if (!filesList) return;
  filesList.innerHTML = "<div class='loading'>Loading...</div>";
  try {
    const res = await apiFetch(`${API_BASE}/data`);
    if (!res.ok) throw new Error("HTTP " + res.status);
    const data = await res.json();
    const files = data.serverFiles || [];
    if (!files || files.length === 0) {
      filesList.innerHTML = "<div class='muted'>No files on server</div>";
      return;
    }
    filesList.innerHTML = "";
    files.forEach((name) => {
      const row = document.createElement("div");
      row.className = "file-row";
      const label = document.createElement("div");
      label.className = "file-name";
      label.textContent = name;
      const btn = document.createElement("button");
      btn.className = "dl-btn";
      btn.textContent = "Download";
      btn.addEventListener("click", () => downloadFile(name));
      row.appendChild(label);
      row.appendChild(btn);
      filesList.appendChild(row);
    });
  } catch (e) {
    filesList.innerHTML = `<div class='error'>${e.message}</div>`;
  }
}

async function downloadFile(fileName) {
  try {
    const res = await apiFetch(`${API_BASE}/download?file=${encodeURIComponent(fileName)}`, {
      method: "GET",
    });
    if (!res.ok) throw new Error("HTTP " + res.status);
    const disp = res.headers.get("Content-Disposition") || "";
    let suggested = fileName;
    const m = /filename="?([^"]+)"?/.exec(disp);
    if (m && m[1]) suggested = m[1];
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = suggested;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showNotification(`Downloading "${suggested}"...`, 2500);
  } catch (e) {
    showNotification("Download failed: " + e.message);
  }
}

let __loadDataInFlight = false;
async function loadData() {
  if (__loadDataInFlight) return;
  __loadDataInFlight = true;
  const url = `${API_BASE}/data`;
  const settingsContainer = document.getElementById("settingsContainer");
  const menu = document.getElementById("menuSidebar");
  settingsContainer.innerHTML = "";
  menu?.querySelectorAll(".submenu, .menu-group, .menu-leaf").forEach((e) => e.remove());
  try {
    const res = await apiFetch(url);
    if (!res.ok) throw new Error("HTTP " + res.status);
    const data = await res.json();
    setStatus(authToken ? "Authenticated" : "No-auth mode");
    for (const [sectionName, content] of Object.entries(data)) {
      if (sectionName === "menuData") {
        renderMenu(menu, content);
      } else if (sectionName === "serverFiles") {
        
      } else {
        const h2 = document.createElement("h2");
        h2.textContent = sectionName;
        settingsContainer.appendChild(h2);
        const items = Object.entries(content);
        items.sort(([, a], [, b]) => (a.position ?? 999) - (b.position ?? 999));
        for (const [key, settingObj] of items) {
          const inputEl = renderInput(key, settingObj);
          settingsContainer.appendChild(inputEl);
        }
      }
    }
    fetchFiles();
  } catch (e) {
    settingsContainer.innerHTML = "<div class='error'>" + e.message + "</div>";
  } finally {
    __loadDataInFlight = false;
  }
}

document.addEventListener("DOMContentLoaded", () => {
  createModal();
  createNotificationContainer();
  const existing = loadSavedToken();
  if (existing) {
    setStatus("Authenticated");
    startRenewSchedule();
  } else {
    saveToken(DEV_FIXED_TOKEN);
    setStatus("Authenticated (dev)");
    startRenewSchedule();
  }
  document.getElementById("fetchBtn")?.removeAttribute("disabled");
  document.getElementById("fetchBtn")?.addEventListener("click", loadData);
  const loginForm = document.getElementById("loginForm");
  if (loginForm) {
    loginForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const u = loginForm.querySelector('input[name="username"]')?.value ?? "";
      const p = loginForm.querySelector('input[name="password"]')?.value ?? "";
      if (!u || !p) { showModal("Please enter username and password."); return; }
      await login(u, p);
    });
  }
  document.getElementById("refreshFilesBtn")?.addEventListener("click", fetchFiles);
});

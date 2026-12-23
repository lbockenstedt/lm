const notice = document.querySelector("#notice");
let csrfToken = "";
let browserEnrollmentProof = "";

// Keep the generated proof in this page only; the operator sees its fingerprint.
async function prepareBrowserEnrollment() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  browserEnrollmentProof = Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(browserEnrollmentProof));
  document.querySelector("#browser-fingerprint").textContent =
    Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
  document.querySelector("#browser-fingerprint-container").hidden = false;
  document.querySelector("#operator-proof").hidden = true;
  document.querySelector("#proof").disabled = true;
  document.querySelector("#enrollment-instructions").textContent =
    "Have an authorized administrator approve this exact fingerprint. Keep this page open.";
}

// Keep setup calls same-origin and use the HttpOnly cookie for authentication.
async function api(path, options = {}) {
  const headers = { Accept: "application/json", "X-Requested-With": "DeveloperPortal", ...options.headers };
  if (options.body) headers["Content-Type"] = "application/json";
  if (csrfToken && options.method && options.method !== "GET") headers["X-CSRF-Token"] = csrfToken;
  const response = await fetch(path, {
    ...options,
    headers,
    credentials: "same-origin",
    cache: "no-store",
  });
  const contentType = response.headers.get("content-type") || "";
  const body = contentType.includes("application/json") ? await response.json() : null;
  if (!response.ok) {
    const error = new Error(body?.detail || `Request failed (${response.status})`);
    error.status = response.status;
    throw error;
  }
  if (response.status === 204) return {};
  if (!body) throw new Error("The server returned an invalid response.");
  return body;
}

// Show messages as text; never interpret server data as markup.
function showNotice(message, isError = false) {
  notice.textContent = message;
  notice.classList.toggle("error", isError);
}

// Populate the nonsecret Azure form from the authenticated setup response.
function fillAzureConfig(config) {
  if (!config) return;
  for (const field of ["tenant_id", "client_id", "redirect_uri", "developer_group_id",
    "admin_group_id", "key_path", "cert_path"]) {
    document.querySelector(`#${field.replaceAll("_", "-")}`).value = config[field] || "";
  }
  document.querySelector("#redirect-uris").value = (config.redirect_uris || []).join("\n");
  document.querySelector("#azure-state").textContent =
    "Configuration is saved, but Entra sign-in is inactive until the host integration verifies it.";
}

// Show only the first-password form, password login, or authenticated admin setup.
async function initialize() {
  try {
    const status = await api("/api/setup/status");
    if (status.setup_required) {
      if (status.browser_enrollment_available) {
        await prepareBrowserEnrollment();
        document.querySelector("#enrollment-form").hidden = false;
      }
      document.querySelector("#enrollment").hidden = false;
      showNotice(status.browser_enrollment_available
        ? "Awaiting administrator approval; your private proof stays in this page."
        : "Initial setup is unavailable until the private access and approval paths are verified.");
      return;
    }
    let session;
    try {
      session = await api("/api/setup/session");
    } catch (error) {
      if (error.status !== 401) throw error;
      document.querySelector("#login").hidden = false;
      showNotice("Sign in with the administrator password to configure Entra.");
      return;
    }
    csrfToken = session.csrf_token || "";
    fillAzureConfig(session.azure_config);
    document.querySelector("#admin-portal").hidden = false;
    document.querySelector("#logout").hidden = false;
    document.querySelector("#azure-state").textContent = status.azure_config_saved
      ? "Configuration saved. Entra sign-in remains inactive until verified host integration."
      : "Save the nonsecret OIDC settings after provisioning the VM certificate and key.";
    showNotice("Private administrator setup session active.");
  } catch (error) {
    showNotice(error.message, true);
  }
}

// Submit the one-time VM-console proof and set the first administrator password.
document.querySelector("#enrollment-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const proofField = document.querySelector("#proof");
  const passwordField = document.querySelector("#first-password");
  const confirmField = document.querySelector("#confirm-password");
  if (passwordField.value !== confirmField.value) {
    showNotice("Passwords do not match.", true);
    return;
  }
  try {
    const result = await api("/api/setup/enroll", {
      method: "POST",
      body: JSON.stringify({
        proof: browserEnrollmentProof || proofField.value,
        password: passwordField.value,
        password_confirm: confirmField.value,
      }),
    });
    csrfToken = result.csrf_token || "";
    browserEnrollmentProof = "";
    document.querySelector("#enrollment").hidden = true;
    document.querySelector("#admin-portal").hidden = false;
    document.querySelector("#logout").hidden = false;
    showNotice("Administrator password set. Continue by configuring Azure / Entra.");
  } catch (error) {
    showNotice(error.message, true);
  } finally {
    proofField.value = "";
    passwordField.value = "";
    confirmField.value = "";
  }
});

// Authenticate the local administrator without persisting the password in the browser.
document.querySelector("#login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const password = document.querySelector("#admin-password");
  try {
    const result = await api("/api/setup/login", {
      method: "POST",
      body: JSON.stringify({ password: password.value }),
    });
    csrfToken = result.csrf_token || "";
    document.querySelector("#login").hidden = true;
    await initialize();
  } catch (error) {
    showNotice(error.message, true);
  } finally {
    password.value = "";
  }
});

// Save validated nonsecret Entra fields; the server never receives private-key contents.
document.querySelector("#azure-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const redirectUris = document.querySelector("#redirect-uris").value
    .split(/\r?\n/).map((value) => value.trim()).filter(Boolean);
  const config = {
    tenant_id: document.querySelector("#tenant-id").value.trim(),
    client_id: document.querySelector("#client-id").value.trim(),
    redirect_uri: document.querySelector("#redirect-uri").value.trim(),
    redirect_uris: redirectUris,
    developer_group_id: document.querySelector("#developer-group-id").value.trim(),
    admin_group_id: document.querySelector("#admin-group-id").value.trim(),
    key_path: document.querySelector("#key-path").value.trim(),
    cert_path: document.querySelector("#cert-path").value.trim(),
  };
  try {
    const result = await api("/api/setup/azure-config", {
      method: "PUT",
      body: JSON.stringify(config),
    });
    document.querySelector("#azure-state").textContent = result.message;
    showNotice("Nonsecret Azure configuration saved.");
  } catch (error) {
    showNotice(error.message, true);
  }
});

// End the administrator session and clear the browser-held CSRF token.
document.querySelector("#logout").addEventListener("click", async () => {
  try {
    await api("/api/setup/logout", { method: "POST", body: "{}" });
    csrfToken = "";
    document.querySelector("#admin-portal").hidden = true;
    document.querySelector("#logout").hidden = true;
    document.querySelector("#login").hidden = false;
    showNotice("Signed out.");
  } catch (error) {
    showNotice(error.message, true);
  }
});

initialize();

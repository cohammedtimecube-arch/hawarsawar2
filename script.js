
"use strict";

const API_BASE = "https://hawarsawar2.onrender.com";

const SUPABASE_URL =
  "https://hpoiqkjwljlfmcdxctge.supabase.co";

// Replace this with your PUBLIC Supabase publishable key.
// Never put the secret/service-role key here.
const SUPABASE_PUBLISHABLE_KEY =
  "PASTE_PUBLIC_PUBLISHABLE_KEY_HERE";

let supabaseClient = null;

function updateText(id, value) {
  const element = document.getElementById(id);

  if (element) {
    element.textContent = value;
  }
}

function showMessage(message) {
  updateText("auth-message", message);
}

function setSignedInUI(signedIn, email = "") {
  const loginForm = document.getElementById("login-form");
  const logoutButton = document.getElementById("logout-button");

  if (loginForm) {
    loginForm.hidden = signedIn;
  }

  if (logoutButton) {
    logoutButton.hidden = !signedIn;
  }

  updateText(
    "account-status",
    signedIn ? "Signed in" : "Not signed in"
  );

  updateText(
    "account-email",
    signedIn ? email : "No active session"
  );
}

async function getAPI(path, token = null) {
  const headers = {
    "Accept": "application/json"
  };

  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  const response = await fetch(`${API_BASE}${path}`, {
    method: "GET",
    headers
  });

  const data = await response.json();

  if (!response.ok) {
    throw new Error(data.error || `API returned ${response.status}`);
  }

  return data;
}

async function loadSystemHealth() {
  try {
    const data = await getAPI("/api/health");

    const status = document.querySelector(".system-status");

    if (status) {
      status.textContent =
        `API online · Version ${data.version}`;
    }
  } catch (error) {
    console.error("Health check failed:", error.message);

    const status = document.querySelector(".system-status");

    if (status) {
      status.textContent = "API connection unavailable";
    }
  }
}

async function loadCellularStatus() {
  try {
    const data = await getAPI("/api/integrations");
    const integrations = data.integrations || {};

    updateText(
      "cellular-status",
      integrations.cellular?.connected
        ? "Connected"
        : "Not connected"
    );

    console.log("Integration status loaded.");
  } catch (error) {
    console.error(
      "Integration status unavailable:",
      error.message
    );
  }
}

async function loadAuthenticatedDashboard(session) {
  if (!session?.access_token) {
    setSignedInUI(false);
    updateText("workspace-status", "Sign-in required");
    updateText("workspace-roles", "Roles: not loaded");
    updateText("admin-status", "Sign-in required");
    return;
  }

  try {
    const data = await getAPI(
      "/api/auth/me",
      session.access_token
    );

    const roles = Array.isArray(data.roles)
      ? data.roles
      : [];

    setSignedInUI(true, data.user?.email || "Signed-in account");

    updateText(
      "workspace-status",
      "Authenticated"
    );

    updateText(
      "workspace-roles",
      roles.length
        ? `Roles: ${roles.join(", ")}`
        : "Roles: no approved roles"
    );

    updateText(
      "admin-status",
      roles.includes("admin")
        ? "Administrator role detected"
        : "Administrator access not assigned"
    );

    if (roles.includes("admin")) {
      try {
        const adminData = await getAPI(
          "/api/admin/status",
          session.access_token
        );

        updateText(
          "admin-status",
          adminData.bootstrapCompleted
            ? "Administrator active"
            : "Administrator bootstrap pending"
        );
      } catch (error) {
        updateText(
          "admin-status",
          "Administrator status unavailable"
        );
      }
    }

    showMessage("Account session verified.");

  } catch (error) {
    console.error(
      "Dashboard authentication failed:",
      error.message
    );

    setSignedInUI(false);
    updateText("workspace-status", "Session verification failed");
    updateText("workspace-roles", "Roles: unavailable");
    updateText("admin-status", "Status unavailable");

    showMessage(
      "Could not verify your session. Please sign in again."
    );
  }
}

async function handleLogin(event) {
  event.preventDefault();

  if (!supabaseClient) {
    showMessage("Supabase configuration is incomplete.");
    return;
  }

  const email = document.getElementById("email")?.value.trim();
  const password = document.getElementById("password")?.value;
  const loginButton = document.getElementById("login-button");

  if (!email || !password) {
    showMessage("Enter your email and password.");
    return;
  }

  if (loginButton) {
    loginButton.disabled = true;
    loginButton.textContent = "Signing in...";
  }

  try {
    const { data, error } =
      await supabaseClient.auth.signInWithPassword({
        email,
        password
      });

    if (error) {
      throw error;
    }

    const passwordInput = document.getElementById("password");

    if (passwordInput) {
      passwordInput.value = "";
    }

    await loadAuthenticatedDashboard(data.session);

  } catch (error) {
    console.error("Sign-in failed:", error.message);
    showMessage("Sign-in failed. Check your details and try again.");
  } finally {
    if (loginButton) {
      loginButton.disabled = false;
      loginButton.textContent = "Sign in";
    }
  }
}

async function handleLogout() {
  if (!supabaseClient) return;

  const { error } = await supabaseClient.auth.signOut();

  if (error) {
    showMessage("Sign-out failed. Please try again.");
    return;
  }

  setSignedInUI(false);
  updateText("workspace-status", "Sign-in required");
  updateText("workspace-roles", "Roles: not loaded");
  updateText("admin-status", "Administrator status requires sign-in");

  showMessage("Signed out.");
}

async function initialiseDashboard() {
  await loadSystemHealth();
  await loadCellularStatus();

  if (
    !window.supabase ||
    SUPABASE_PUBLISHABLE_KEY ===
      "PASTE_PUBLIC_PUBLISHABLE_KEY_HERE"
  ) {
    showMessage("Supabase public key configuration is required.");
    return;
  }

  supabaseClient = window.supabase.createClient(
    SUPABASE_URL,
    SUPABASE_PUBLISHABLE_KEY
  );

  const loginForm = document.getElementById("login-form");
  const logoutButton = document.getElementById("logout-button");

  loginForm?.addEventListener("submit", handleLogin);
  logoutButton?.addEventListener("click", handleLogout);

  const { data, error } =
    await supabaseClient.auth.getSession();

  if (error) {
    showMessage("Could not restore the account session.");
    return;
  }

  await loadAuthenticatedDashboard(data.session);

  supabaseClient.auth.onAuthStateChange(
    async (event, session) => {
      if (event === "SIGNED_OUT") {
        setSignedInUI(false);
        updateText("workspace-status", "Sign-in required");
        updateText("workspace-roles", "Roles: not loaded");
        updateText("admin-status", "Sign-in required");
      }
    }
  );
}

document.addEventListener(
  "DOMContentLoaded",
  initialiseDashboard
);

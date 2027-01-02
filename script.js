
"use strict";

const API_BASE = "https://hawarsawar2.onrender.com";

async function getAPI(path) {
  const response = await fetch(`${API_BASE}${path}`, {
    method: "GET",
    headers: {
      "Accept": "application/json"
    }
  });

  if (!response.ok) {
    throw new Error(`API returned ${response.status}`);
  }

  return await response.json();
}

function updateText(id, value) {
  const element = document.getElementById(id);

  if (element) {
    element.textContent = value;
  }
}

async function loadSystemHealth() {
  try {
    const data = await getAPI("/api/health");

    updateText(
      "account-status",
      "Sign-in integration not configured"
    );

    updateText(
      "account-email",
      "Account details unavailable"
    );

    updateText(
      "workspace-status",
      "Sign-in required"
    );

    updateText(
      "workspace-roles",
      "Roles: not loaded"
    );

    updateText(
      "admin-status",
      "Administrator status requires sign-in"
    );

    const status = document.querySelector(".system-status");

    if (status) {
      status.textContent =
        `API online · Version ${data.version}`;
    }

  } catch (error) {
    console.error("Health check failed:", error.message);

    updateText("account-status", "API unavailable");
    updateText("workspace-status", "Connection unavailable");
    updateText("admin-status", "Status unavailable");

    const status = document.querySelector(".system-status");

    if (status) {
      status.textContent = "API connection unavailable";
    }
  }
}

async function loadCellularStatus() {
  try {
    const data = await getAPI("/api/integrations");
    const cellular = data.integrations;

    if (cellular?.government?.authorised) {
      document.querySelectorAll(".panel").forEach(panel => {
        if (panel.querySelector("h3")?.textContent === "Government Review") {
          panel.querySelector("p").textContent = "Authorised";
        }
      });
    }

    if (cellular?.carrier?.authorised) {
      document.querySelectorAll(".panel").forEach(panel => {
        if (panel.querySelector("h3")?.textContent === "Carrier Review") {
          panel.querySelector("p").textContent = "Authorised";
        }
      });
    }

    console.log("Cellular status loaded.");

  } catch (error) {
    console.error("Cellular status unavailable:", error.message);
  }
}

async function initialiseDashboard() {
  await loadSystemHealth();
  await loadCellularStatus();
}

document.addEventListener(
  "DOMContentLoaded",
  initialiseDashboard
);

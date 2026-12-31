"use strict";

/* ==========================================
   HAWARSAWAR3
   MAIN APPLICATION
   ========================================== */

document.addEventListener("DOMContentLoaded", () => {
    const $ = (id) => document.getElementById(id);

    const elements = {
        loginForm: $("loginForm"),
        registerForm: $("registerForm"),
        loginEmail: $("loginEmail"),
        loginPassword: $("loginPassword"),
        registerName: $("registerName"),
        registerEmail: $("registerEmail"),
        registerPassword: $("registerPassword"),
        loginButton: $("loginButton"),
        registerButton: $("registerButton"),
        logoutButton: $("logoutButton"),
        authMessage: $("authMessage"),
        loginPanel: $("loginPanel"),
        registerPanel: $("registerPanel"),
        dashboard: $("dashboard"),
        alertTitle: $("alertTitle"),
        alertBody: $("alertBody"),
        alertPriority: $("alertPriority"),
        validateAlertButton: $("validateAlertButton"),
        alertMessage: $("alertMessage")
    };

    function showMessage(element, message, isError = false) {
        if (!element) return;

        element.textContent = message;
        element.style.color = isError ? "#b42318" : "#247a45";
    }

    function showPanel(panel) {
        if (elements.loginPanel) {
            elements.loginPanel.hidden = panel !== "login";
        }

        if (elements.registerPanel) {
            elements.registerPanel.hidden = panel !== "register";
        }

        if (elements.dashboard) {
            elements.dashboard.hidden = panel !== "dashboard";
        }
    }

    function authAvailable() {
        return Boolean(
            window.HawarAuth &&
            typeof window.HawarAuth.signIn === "function"
        );
    }

    async function refreshSession() {
        if (!authAvailable()) {
            showPanel("login");
            showMessage(
                elements.authMessage,
                "Authentication module is unavailable. Check script loading.",
                true
            );
            return;
        }

        const result = await window.HawarAuth.getSession();

        if (!result.success) {
            showPanel("login");
            showMessage(elements.authMessage, result.message, true);
            return;
        }

        showPanel(result.session ? "dashboard" : "login");
    }

    async function handleLogin(event) {
        event.preventDefault();

        if (!authAvailable()) {
            showMessage(elements.authMessage, "Authentication unavailable.", true);
            return;
        }

        const email = elements.loginEmail?.value.trim();
        const password = elements.loginPassword?.value;

        if (!email || !password) {
            showMessage(elements.authMessage, "Enter your email and password.", true);
            return;
        }

        if (elements.loginButton) {
            elements.loginButton.disabled = true;
        }

        const result = await window.HawarAuth.signIn(email, password);

        if (elements.loginButton) {
            elements.loginButton.disabled = false;
        }

        if (!result.success) {
            showMessage(elements.authMessage, result.message, true);
            return;
        }

        showMessage(elements.authMessage, "Signed in successfully.");
        await refreshSession();
    }

    async function handleRegister(event) {
        event.preventDefault();

        if (!authAvailable()) {
            showMessage(elements.authMessage, "Authentication unavailable.", true);
            return;
        }

        const name = elements.registerName?.value.trim();
        const email = elements.registerEmail?.value.trim();
        const password = elements.registerPassword?.value;

        if (!name || !email || !password) {
            showMessage(elements.authMessage, "Complete all registration fields.", true);
            return;
        }

        if (password.length < 8) {
            showMessage(elements.authMessage, "Password must be at least 8 characters.", true);
            return;
        }

        if (elements.registerButton) {
            elements.registerButton.disabled = true;
        }

        const result = await window.HawarAuth.signUp(
            email,
            password,
            name
        );

        if (elements.registerButton) {
            elements.registerButton.disabled = false;
        }

        if (!result.success) {
            showMessage(elements.authMessage, result.message, true);
            return;
        }

        showMessage(
            elements.authMessage,
            result.message || "Registration submitted."
        );

        if (elements.registerForm) {
            elements.registerForm.reset();
        }
    }

    async function handleLogout() {
        if (!authAvailable()) return;

        const result = await window.HawarAuth.signOut();

        if (!result.success) {
            showMessage(elements.authMessage, result.message, true);
            return;
        }

        showPanel("login");
        showMessage(elements.authMessage, "You have signed out.");
    }

    async function handleAlertValidation() {
        if (!window.HawarAPI ||
            typeof window.HawarAPI.validateAlert !== "function") {
            showMessage(elements.alertMessage, "API module unavailable.", true);
            return;
        }

        const title = elements.alertTitle?.value.trim();
        const body = elements.alertBody?.value.trim();
        const priority = elements.alertPriority?.value;

        if (!title || !body || !priority) {
            showMessage(elements.alertMessage, "Complete all alert fields.", true);
            return;
        }

        const result = await window.HawarAPI.validateAlert(
            title,
            body,
            priority
        );

        if (!result.success) {
            showMessage(
                elements.alertMessage,
                result.message || "Validation failed.",
                true
            );
            return;
        }

        showMessage(
            elements.alertMessage,
            "Draft passed basic validation. No alert was transmitted."
        );
    }

    elements.loginForm?.addEventListener("submit", handleLogin);
    elements.registerForm?.addEventListener("submit", handleRegister);
    elements.logoutButton?.addEventListener("click", handleLogout);
    elements.validateAlertButton?.addEventListener(
        "click",
        handleAlertValidation
    );

    $("showRegister")?.addEventListener("click", () => {
        showPanel("register");
    });

    $("showLogin")?.addEventListener("click", () => {
        showPanel("login");
    });

    refreshSession();

    console.log("HawarSawar3 application loaded.");
});

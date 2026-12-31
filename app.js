
"use strict";

/* ==========================================
   HAWARSAWAR
   MAIN APPLICATION
   ========================================== */

document.addEventListener("DOMContentLoaded", () => {

    const $ = (id) => document.getElementById(id);

    /* ======================================
       ELEMENTS
       ====================================== */

    const elements = {
        loginPanel: $("loginPanel"),
        registerPanel: $("registerPanel"),
        dashboard: $("dashboard"),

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

        showRegister: $("showRegister"),
        showLogin: $("showLogin"),

        authMessage: $("authMessage"),

        alertTitle: $("alertTitle"),
        alertBody: $("alertBody"),
        alertPriority: $("alertPriority"),
        validateAlertButton: $("validateAlertButton"),
        alertMessage: $("alertMessage")
    };

    /* ======================================
       MESSAGE DISPLAY
       ====================================== */

    function showMessage(element, message, isError = false) {
        if (!element) return;

        element.textContent = message;
        element.style.color = isError ? "#b42318" : "#247a45";
    }

    /* ======================================
       PANEL NAVIGATION
       ====================================== */

    function showPanel(panelName) {

        if (elements.loginPanel) {
            elements.loginPanel.hidden = panelName !== "login";
        }

        if (elements.registerPanel) {
            elements.registerPanel.hidden = panelName !== "register";
        }

        if (elements.dashboard) {
            elements.dashboard.hidden = panelName !== "dashboard";
        }

        if (elements.authMessage) {
            elements.authMessage.textContent = "";
        }

        console.log("HawarSawar panel:", panelName);
    }

    /* ======================================
       BUTTON NAVIGATION
       ====================================== */

    elements.showRegister?.addEventListener("click", () => {
        showPanel("register");
    });

    elements.showLogin?.addEventListener("click", () => {
        showPanel("login");
    });

    /* ======================================
       AUTHENTICATION CHECK
       ====================================== */

    function authAvailable() {

        return Boolean(
            window.HawarAuth &&
            typeof window.HawarAuth.signIn === "function" &&
            typeof window.HawarAuth.signUp === "function" &&
            typeof window.HawarAuth.signOut === "function" &&
            typeof window.HawarAuth.getSession === "function"
        );
    }

    /* ======================================
       SESSION CHECK
       ====================================== */

    async function refreshSession() {

        if (!authAvailable()) {
            showPanel("login");

            showMessage(
                elements.authMessage,
                "Authentication module unavailable. Check Supabase scripts.",
                true
            );

            return;
        }

        try {

            const result = await window.HawarAuth.getSession();

            if (!result.success) {
                showPanel("login");

                showMessage(
                    elements.authMessage,
                    result.message || "Unable to check your session.",
                    true
                );

                return;
            }

            if (result.session) {
                showPanel("dashboard");
            } else {
                showPanel("login");
            }

        } catch (error) {

            console.error("Session error:", error);

            showPanel("login");

            showMessage(
                elements.authMessage,
                "Could not connect to authentication.",
                true
            );
        }
    }

    /* ======================================
       LOGIN
       ====================================== */

    async function handleLogin(event) {

        event.preventDefault();

        if (!authAvailable()) {
            showMessage(
                elements.authMessage,
                "Authentication is not available.",
                true
            );

            return;
        }

        const email = elements.loginEmail?.value.trim();
        const password = elements.loginPassword?.value;

        if (!email || !password) {

            showMessage(
                elements.authMessage,
                "Enter your email and password.",
                true
            );

            return;
        }

        elements.loginButton.disabled = true;
        elements.loginButton.textContent = "Signing in...";

        try {

            const result = await window.HawarAuth.signIn(
                email,
                password
            );

            if (!result.success) {

                showMessage(
                    elements.authMessage,
                    result.message || "Sign in failed.",
                    true
                );

                return;
            }

            showMessage(
                elements.authMessage,
                "Sign in successful."
            );

            await refreshSession();

        } catch (error) {

            console.error("Login error:", error);

            showMessage(
                elements.authMessage,
                "Login could not be completed.",
                true
            );

        } finally {

            elements.loginButton.disabled = false;
            elements.loginButton.textContent = "Sign in";
        }
    }

    /* ======================================
       REGISTRATION
       ====================================== */

    async function handleRegister(event) {

        event.preventDefault();

        if (!authAvailable()) {

            showMessage(
                elements.authMessage,
                "Authentication is not available.",
                true
            );

            return;
        }

        const name = elements.registerName?.value.trim();
        const email = elements.registerEmail?.value.trim();
        const password = elements.registerPassword?.value;

        if (!name || !email || !password) {

            showMessage(
                elements.authMessage,
                "Complete all registration fields.",
                true
            );

            return;
        }

        if (password.length < 8) {

            showMessage(
                elements.authMessage,
                "Password must contain at least 8 characters.",
                true
            );

            return;
        }

        elements.registerButton.disabled = true;
        elements.registerButton.textContent = "Registering...";

        try {

            const result = await window.HawarAuth.signUp(
                email,
                password,
                name
            );

            if (!result.success) {

                showMessage(
                    elements.authMessage,
                    result.message || "Registration failed.",
                    true
                );

                return;
            }

            showMessage(
                elements.authMessage,
                result.message || "Registration submitted successfully."
            );

            elements.registerForm.reset();

        } catch (error) {

            console.error("Registration error:", error);

            showMessage(
                elements.authMessage,
                "Registration could not be completed.",
                true
            );

        } finally {

            elements.registerButton.disabled = false;
            elements.registerButton.textContent = "Register";
        }
    }

    /* ======================================
       LOGOUT
       ====================================== */

    async function handleLogout() {

        if (!authAvailable()) {

            showMessage(
                elements.authMessage,
                "Authentication is not available.",
                true
            );

            return;
        }

        elements.logoutButton.disabled = true;

        try {

            const result = await window.HawarAuth.signOut();

            if (!result.success) {

                showMessage(
                    elements.authMessage,
                    result.message || "Sign out failed.",
                    true
                );

                return;
            }

            showPanel("login");

            showMessage(
                elements.authMessage,
                "You have signed out."
            );

        } catch (error) {

            console.error("Logout error:", error);

            showMessage(
                elements.authMessage,
                "Sign out could not be completed.",
                true
            );

        } finally {

            elements.logoutButton.disabled = false;
        }
    }

    /* ======================================
       ALERT DRAFT VALIDATION
       ====================================== */

    async function handleAlertValidation() {

        if (
            !window.HawarAPI ||
            typeof window.HawarAPI.validateAlert !== "function"
        ) {

            showMessage(
                elements.alertMessage,
                "API module unavailable. Check api.js.",
                true
            );

            return;
        }

        const title = elements.alertTitle?.value.trim();
        const body = elements.alertBody?.value.trim();
        const priority = elements.alertPriority?.value;

        if (!title || !body || !priority) {

            showMessage(
                elements.alertMessage,
                "Complete all draft fields.",
                true
            );

            return;
        }

        elements.validateAlertButton.disabled = true;
        elements.validateAlertButton.textContent = "Validating...";

        try {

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

        } catch (error) {

            console.error("Draft validation error:", error);

            showMessage(
                elements.alertMessage,
                "Draft validation could not be completed.",
                true
            );

        } finally {

            elements.validateAlertButton.disabled = false;
            elements.validateAlertButton.textContent = "Validate draft";
        }
    }

    /* ======================================
       CONNECT ALL BUTTONS AND FORMS
       ====================================== */

    elements.loginForm?.addEventListener(
        "submit",
        handleLogin
    );

    elements.registerForm?.addEventListener(
        "submit",
        handleRegister
    );

    elements.logoutButton?.addEventListener(
        "click",
        handleLogout
    );

    elements.validateAlertButton?.addEventListener(
        "click",
        handleAlertValidation
    );

    /* ======================================
       INITIALISE APPLICATION
       ====================================== */

    console.log("HawarSawar application initialising.");

    showPanel("login");

    refreshSession();

});

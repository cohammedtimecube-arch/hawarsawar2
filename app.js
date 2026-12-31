"use strict";
document.addEventListener("DOMContentLoaded", () => {
    const $ = id => document.getElementById(id);
    const loginPanel = $("loginPanel");
    const registerPanel = $("registerPanel");
    const dashboard = $("dashboard");
    const authMessage = $("authMessage");
    const alertMessage = $("alertMessage");
    function message(element, text) {
        if (element) element.textContent = text;
    }
    function showPanel(panel) {
        [loginPanel, registerPanel, dashboard].forEach(item => {
            if (item) item.classList.add("hidden");
        });
        if (panel) panel.classList.remove("hidden");
    }
    function showLogin() {
        showPanel(loginPanel);
    }
    function showRegister() {
        showPanel(registerPanel);
    }
    function showDashboard(user) {
        showPanel(dashboard);
        if ($("welcomeMessage")) {
            $("welcomeMessage").textContent =
                "Welcome, " +
                (user?.user_metadata?.full_name || user?.email || "User");
        }
    }
    function getAuth() {
        if (!window.HawarAuth) {
            throw new Error(
                "Authentication module unavailable. Check Supabase scripts."
            );
        }
        return window.HawarAuth;
    }
    $("showRegister")?.addEventListener("click", () => {
        message(authMessage, "");
        showRegister();
    });
    $("showLogin")?.addEventListener("click", () => {
        message(authMessage, "");
        showLogin();
    });
    // LOGIN
    $("loginForm")?.addEventListener("submit", async event => {
        event.preventDefault();
        const button = $("loginButton");
        const email = $("loginEmail").value.trim();
        const password = $("loginPassword").value;
        button.disabled = true;
        button.textContent = "Signing in...";
        try {
            const result = await getAuth().signIn(email, password);
            if (!result.success) {
                throw new Error(result.message);
            }
            message(authMessage, "Login successful.");
            showDashboard(result.data?.user);
        } catch (error) {
            message(authMessage, error.message || "Login failed.");
        } finally {
            button.disabled = false;
            button.textContent = "Login";
        }
    });
    // REGISTRATION
    $("registerForm")?.addEventListener("submit", async event => {
        event.preventDefault();
        const button = $("registerButton");
        const fullName = $("registerName").value.trim();
        const email = $("registerEmail").value.trim();
        const password = $("registerPassword").value;
        if (!fullName || !email || password.length < 8) {
            message(authMessage,
                "Enter your name, a valid email, and a password of at least 8 characters."
            );
            return;
        }
        button.disabled = true;
        button.textContent = "Creating account...";
        try {
            const result = await getAuth().signUp(
                email,
                password,
                fullName
            );
            if (!result.success) {
                throw new Error(result.message);
            }
            message(
                authMessage,
                result.message || "Registration successful. Check your email if confirmation is required."
            );
            $("registerForm").reset();
        } catch (error) {
            message(authMessage, error.message || "Registration failed.");
        } finally {
            button.disabled = false;
            button.textContent = "Create Account";
        }
    });
    // LOGOUT
    $("logoutButton")?.addEventListener("click", async () => {
        try {
            const result = await getAuth().signOut();
            if (!result.success) {
                throw new Error(result.message);
            }
            showLogin();
            message(authMessage, "You have logged out.");
        } catch (error) {
            message(authMessage, error.message || "Logout failed.");
        }
    });
    // DRAFT VALIDATION ONLY
    $("validateAlertButton")?.addEventListener("click", async () => {
        const title = $("alertTitle").value.trim();
        const body = $("alertBody").value.trim();
        const priority = $("alertPriority").value;
        if (!title || !body) {
            message(alertMessage, "Enter a draft title and message.");
            return;
        }
        const button = $("validateAlertButton");
        button.disabled = true;
        button.textContent = "Validating...";
        try {
            if (!window.HawarAPI) {
                throw new Error("Backend API module unavailable.");
            }
            const result = await window.HawarAPI.validateAlert(
                title,
                body,
                priority
            );
            if (!result.success) {
                throw new Error(result.message || "Validation failed.");
            }
            message(
                alertMessage,
                result.message || "Draft validation completed. No alert was transmitted."
            );
        } catch (error) {
            message(alertMessage, error.message);
        } finally {
            button.disabled = false;
            button.textContent = "Validate Draft";
        }
    });
    // CHECK EXISTING SESSION
    async function restoreSession() {
        try {
            const result = await getAuth().getSession();
            if (result.success && result.session?.user) {
                showDashboard(result.session.user);
            } else {
                showLogin();
            }
        } catch (error) {
            console.error("Session check:", error);
            showLogin();
            message(authMessage, error.message);
        }
    }
    showLogin();
    restoreSession();
    console.log("HawarSawar application loaded.");
});

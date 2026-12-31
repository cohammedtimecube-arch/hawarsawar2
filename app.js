"use strict";
document.addEventListener("DOMContentLoaded", () => {
    const get = id => document.getElementById(id);
    const loginPanel = get("loginPanel");
    const registerPanel = get("registerPanel");
    const dashboard = get("dashboard");
    function showPanel(panel) {
        [loginPanel, registerPanel, dashboard].forEach(item => {
            if (item) {
                item.classList.add("hidden");
            }
        });
        if (panel) {
            panel.classList.remove("hidden");
            panel.style.display = "block";
        }
    }
    function showLogin() {
        showPanel(loginPanel);
    }
    function showRegister() {
        showPanel(registerPanel);
    }
    get("showRegister")?.addEventListener("click", showRegister);
    get("showLogin")?.addEventListener("click", showLogin);
    // Initial screen
    showLogin();
    console.log("HawarSawar panel navigation loaded.");
});

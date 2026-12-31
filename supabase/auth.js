"use strict";
/* ==========================================
   HAWARSAWAR
   SUPABASE AUTHENTICATION
   ========================================== */
(() => {
    const PROJECT_URL =
        "https://hpoiqkjwljlfmcdxctge.supabase.co";
    const PUBLISHABLE_KEY =
        "sb_publishable_mc6bvUQ11fRcuCbmwRvmgg_mHjBA9g-";
    let supabaseClient = null;
    function loadSupabase() {
        return new Promise((resolve, reject) => {
            if (window.supabase?.createClient) {
                resolve();
                return;
            }
            const existing = document.querySelector(
                'script[data-hawar-supabase="true"]'
            );
            if (existing) {
                existing.addEventListener("load", resolve, { once: true });
                existing.addEventListener(
                    "error",
                    () => reject(new Error("Supabase library failed to load.")),
                    { once: true }
                );
                return;
            }
            const script = document.createElement("script");
            script.src =
                "https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2";
            script.dataset.hawarSupabase = "true";
            script.onload = resolve;
            script.onerror = () => {
                reject(new Error("Could not load Supabase library."));
            };
            document.head.appendChild(script);
        });
    }
    async function initialize() {
        try {
            await loadSupabase();
            supabaseClient = window.supabase.createClient(
                PROJECT_URL,
                PUBLISHABLE_KEY
            );
            console.log("HawarSawar: Supabase connected.");
            return true;
        } catch (error) {
            console.error("Supabase initialization failed:", error);
            return false;
        }
    }
    const HawarAuth = {
        async ready() {
            if (supabaseClient) return true;
            return await initialize();
        },
        async signUp(email, password, fullName) {
            if (!await this.ready()) {
                return {
                    success: false,
                    message: "Supabase could not initialize."
                };
            }
            try {
                const { data, error } =
                    await supabaseClient.auth.signUp({
                        email: email.trim(),
                        password,
                        options: {
                            data: {
                                full_name: fullName.trim()
                            }
                        }
                    });
                if (error) throw error;
                return {
                    success: true,
                    data,
                    message: data.session
                        ? "Account created successfully."
                        : "Registration submitted. Check your email for confirmation."
                };
            } catch (error) {
                console.error("Sign-up error:", error);
                return {
                    success: false,
                    message: error.message
                };
            }
        },
        async signIn(email, password) {
            if (!await this.ready()) {
                return {
                    success: false,
                    message: "Supabase could not initialize."
                };
            }
            try {
                const { data, error } =
                    await supabaseClient.auth.signInWithPassword({
                        email: email.trim(),
                        password
                    });
                if (error) throw error;
                return {
                    success: true,
                    data,
                    message: "Login successful."
                };
            } catch (error) {
                console.error("Login error:", error);
                return {
                    success: false,
                    message: error.message
                };
            }
        },
        async signOut() {
            if (!await this.ready()) {
                return {
                    success: false,
                    message: "Supabase could not initialize."
                };
            }
            try {
                const { error } =
                    await supabaseClient.auth.signOut();
                if (error) throw error;
                return {
                    success: true,
                    message: "Logged out."
                };
            } catch (error) {
                return {
                    success: false,
                    message: error.message
                };
            }
        },
        async getSession() {
            if (!await this.ready()) {
                return {
                    success: false,
                    session: null,
                    message: "Supabase could not initialize."
                };
            }
            try {
                const { data, error } =
                    await supabaseClient.auth.getSession();
                if (error) throw error;
                return {
                    success: true,
                    session: data.session
                };
            } catch (error) {
                return {
                    success: false,
                    session: null,
                    message: error.message
                };
            }
        },
        getClient() {
            return supabaseClient;
        }
    };
    // Register the module immediately.
    window.HawarAuth = Object.freeze(HawarAuth);
    // Initialize the connection.
    initialize();
})();

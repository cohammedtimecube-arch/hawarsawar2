"use strict";
/* ==========================================
   HAWARSAWAR
   SUPABASE AUTHENTICATION MODULE
   ========================================== */
(() => {
    const config = window.HawarSupabaseConfig;
    if (!config || !config.isConfigured()) {
        console.error("HawarSawar: Supabase configuration unavailable.");
        window.HawarAuth = null;
        return;
    }
    if (!window.supabase || !window.supabase.createClient) {
        console.error("HawarSawar: Supabase library unavailable.");
        window.HawarAuth = null;
        return;
    }
    const client = window.supabase.createClient(
        config.projectUrl,
        config.publishableKey
    );
    const HawarAuth = {
        async signUp(email, password, fullName) {
            try {
                const { data, error } = await client.auth.signUp({
                    email,
                    password,
                    options: {
                        data: {
                            full_name: fullName
                        }
                    }
                });
                if (error) throw error;
                return {
                    success: true,
                    data,
                    message: data.session
                        ? "Account created successfully."
                        : "Registration received. Check your email to confirm your account."
                };
            } catch (error) {
                console.error("Registration error:", error);
                return {
                    success: false,
                    message: error.message || "Registration failed."
                };
            }
        },
        async signIn(email, password) {
            try {
                const { data, error } =
                    await client.auth.signInWithPassword({
                        email,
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
                    message: error.message || "Login failed."
                };
            }
        },
        async signOut() {
            try {
                const { error } = await client.auth.signOut();
                if (error) throw error;
                return {
                    success: true,
                    message: "Logged out successfully."
                };
            } catch (error) {
                console.error("Logout error:", error);
                return {
                    success: false,
                    message: error.message || "Logout failed."
                };
            }
        },
        async getSession() {
            try {
                const { data, error } =
                    await client.auth.getSession();
                if (error) throw error;
                return {
                    success: true,
                    session: data.session
                };
            } catch (error) {
                console.error("Session error:", error);
                return {
                    success: false,
                    session: null,
                    message: error.message || "Unable to check session."
                };
            }
        },
        getClient() {
            return client;
        }
    };
    window.HawarAuth = Object.freeze(HawarAuth);
    console.log("HawarSawar authentication module loaded.");
})();

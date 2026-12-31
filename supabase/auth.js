"use strict";

/* ==========================================
   HAWARSAWAR3
   SUPABASE AUTHENTICATION
   ========================================== */

(function () {
    const config = window.HawarSupabaseConfig;

    if (!config || !config.isConfigured()) {
        console.error("Supabase configuration is missing.");
        return;
    }

    if (!window.supabase?.createClient) {
        console.error("Supabase library is not loaded.");
        return;
    }

    const client = window.supabase.createClient(
        config.projectUrl,
        config.publishableKey
    );

    async function signUp(email, password, fullName) {
        if (!email || !password || !fullName) {
            return {
                success: false,
                message: "Please complete all fields."
            };
        }

        const { data, error } = await client.auth.signUp({
            email: email.trim(),
            password,
            options: {
                data: {
                    full_name: fullName.trim()
                }
            }
        });

        if (error) {
            return {
                success: false,
                message: error.message
            };
        }

        return {
            success: true,
            user: data.user,
            message: "Registration submitted. Check your email if confirmation is required."
        };
    }

    async function signIn(email, password) {
        const { data, error } =
            await client.auth.signInWithPassword({
                email: email.trim(),
                password
            });

        if (error) {
            return {
                success: false,
                message: error.message
            };
        }

        return {
            success: true,
            user: data.user
        };
    }

    async function signOut() {
        const { error } = await client.auth.signOut();

        return error
            ? { success: false, message: error.message }
            : { success: true };
    }

    async function getSession() {
        const { data, error } = await client.auth.getSession();

        return error
            ? { success: false, message: error.message }
            : { success: true, session: data.session };
    }

    window.HawarAuth = Object.freeze({
        client,
        signUp,
        signIn,
        signOut,
        getSession
    });

    console.log("HawarSawar3 authentication module loaded.");

})();

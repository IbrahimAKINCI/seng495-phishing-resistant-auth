// index.html. Kept out of the page so the Content-Security-Policy can forbid inline scripts (Issue #35).
let pendingId = null;
Friction.start("login", "password");

function done() { Friction.end("authenticated"); location.href = "/home.html"; }

$("password-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  Friction.setMethod("password");
  Friction.step("click:login");
  setError("login-error", null);
  try {
    const r = await api("/session/login/password", { method: "POST", body: { username: $("username").value, password: $("password").value } });
    if (r.status === "totp_required") {
      pendingId = r.pending_id;
      Friction.setMethod("password+totp");
      show("password-form", false); show("totp-form"); $("totp-code").focus();
    } else { done(); }
  } catch (err) { Friction.error(err.status || "login"); setError("login-error", err); }
});

$("totp-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  Friction.step("click:verify");
  setError("totp-error", null);
  try {
    await api("/session/login/totp", { method: "POST", body: { pending_id: pendingId, code: $("totp-code").value.trim() } });
    done();
  } catch (err) { Friction.error(err.status || "totp"); setError("totp-error", err); $("totp-code").value = ""; }
});

$("passkey-btn").addEventListener("click", async () => {
  // Issue #32: the flow started when the page loaded; only the method changes here
  Friction.setMethod("passkey");
  Friction.step("click:passkey");
  setError("passkey-error", null);
  try {
    const username = $("username").value.trim() || null;
    const { challenge_id, options } = await api("/auth/webauthn/login/options", { method: "POST", body: { username } });
    const credential = await getPasskey(options);
    await api("/session/login/passkey", { method: "POST", body: { challenge_id, credential } });
    done();
  } catch (err) { Friction.error(err.name || err.status || "passkey"); setError("passkey-error", err.name === "NotAllowedError" ? "Passkey login was cancelled or no passkey was found." : err); }
});

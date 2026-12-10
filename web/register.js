// register.html. Kept out of the page so the Content-Security-Policy can forbid inline scripts (Issue #35).
Friction.start("register", "password");
$("register-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  Friction.step("click:register");
  setError("register-error", null);
  try {
    await api("/auth/register", { method: "POST", body: { username: $("username").value, password: $("password").value } });
    Friction.end("registered");
    location.href = "/?registered=1";
  } catch (err) { Friction.error(err.status || "register"); setError("register-error", err); }
});

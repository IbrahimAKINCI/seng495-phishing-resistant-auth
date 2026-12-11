// recover.html. Kept out of the page so the Content-Security-Policy can forbid inline scripts (Issue #35).
Friction.start("recovery_start", "recovery");
$("start-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  Friction.step("click:start-recovery");
  setError("start-error", null);
  try {
    const r = await api("/recovery/start", { method: "POST", body: { username: $("username").value, code: $("code").value } });
    $("ready-at").textContent = fmtTime(r.ready_at);
    $("recovery-id-out").textContent = r.recovery_id; $("token-out").textContent = r.token;
    $("recovery-id").value = r.recovery_id; $("token").value = r.token;
    show("started-box"); show("start-form", false);
    Friction.end("started");
  } catch (err) { Friction.error(err.status || "recovery"); setError("start-error", err); }
});

$("complete-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  Friction.start("recovery_complete", "recovery");
  Friction.step("click:complete-recovery");
  setError("complete-error", null);
  try {
    await api("/recovery/complete", { method: "POST", body: { recovery_id: $("recovery-id").value.trim(), token: $("token").value.trim(), new_password: $("new-password").value } });
    Friction.end("completed");
    location.href = "/home.html";
  } catch (err) { Friction.error(err.status || "recovery"); setError("complete-error", err); }
});

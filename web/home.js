// home.html. Kept out of the page so the Content-Security-Policy can forbid inline scripts (Issue #35).
function li(text, buttons = []) {
  const el = document.createElement("li");
  el.textContent = text;
  for (const [label, fn, id] of buttons) {
    const b = document.createElement("button");
    b.className = "small secondary"; b.type = "button"; b.textContent = label; if (id) b.id = id;
    b.addEventListener("click", fn);
    el.appendChild(b);
  }
  return el;
}

async function refresh() {
  const me = await loadSession();
  $("welcome").textContent = `Welcome, ${me.username}`;
  $("session-info").textContent = `Logged in with ${me.methods.join(" + ")}. Session ends after 30 minutes without activity, and at the latest ${fmtTime(me.expires_at)}.`;

  // Issue #50: none of the user's credentials can log in under the current policy
  // (after a recovery, for example). Ask them to add one before this session ends.
  const need = { passkey: "a passkey", totp: "an authenticator app (TOTP)" };
  show("setup-box", me.setup_required.length > 0);
  $("setup-text").textContent = me.setup_required.length
    ? `Before you log out, add ${me.setup_required.map((m) => need[m]).join(" or ")} below. The login policy does not accept your password on its own, so without it you cannot log in again.`
    : "";

  const creds = await api("/auth/credentials");
  const pl = $("passkey-list"); pl.innerHTML = "";
  if (!creds.passkeys.length) pl.appendChild(li("No passkeys yet."));
  for (const p of creds.passkeys) {
    pl.appendChild(li(`${p.name} (added ${fmtTime(p.created_at)})`, [
      ["Rename", async () => { const n = prompt("New name", p.name); if (n) { await api(`/auth/credentials/passkeys/${p.id}`, { method: "PATCH", body: { name: n } }); refresh(); } }],
      ["Delete", async () => { try { await api(`/auth/credentials/passkeys/${p.id}`, { method: "DELETE" }); refresh(); } catch (err) { setError("passkey-error", err); } }, `delete-passkey-${p.id}`],
    ]));
  }
  $("totp-status").textContent = creds.totp ? "Active." : "Not set up.";
  show("totp-start-btn", !creds.totp); show("totp-remove-btn", creds.totp);
  $("password-status").textContent = creds.password ? "Set." : "No password. You log in with passkeys.";
  show("password-remove-btn", creds.password);

  const sl = $("session-list"); sl.innerHTML = "";
  for (const s of await api("/session/list")) {
    sl.appendChild(li(`${s.current ? "This session" : "Other session"}: ${s.methods.join(" + ")}, last active ${fmtTime(s.last_seen_at)}`,
      s.current ? [] : [["End", async () => { await api(`/session/${s.session_id}`, { method: "DELETE" }); refresh(); }]]));
  }

  const rec = await api("/recovery/status");
  $("codes-status").textContent = `${rec.codes_left} unused recovery codes.`;
  show("pending-box", rec.pending.length > 0);
  const pend = $("pending-list"); pend.innerHTML = "";
  for (const r of rec.pending) {
    pend.appendChild(li(`Started ${fmtTime(r.created_at)}, can complete after ${fmtTime(r.ready_at)}`,
      [["Cancel recovery", async () => { await api(`/recovery/cancel/${r.recovery_id}`, { method: "POST" }); refresh(); }, "cancel-recovery-btn"]]));
  }

  // Week 10, fatigue scenario: correct passwords that never got their code
  const unfinished = await api("/session/unfinished-logins");
  show("unfinished-box", unfinished.length > 0);
  const ul = $("unfinished-list"); ul.innerHTML = "";
  for (const u of unfinished) ul.appendChild(li(`${fmtTime(u.at)} from ${u.ip}`));

  const nl = $("notification-list"); nl.innerHTML = "";
  for (const n of await api("/recovery/notifications")) nl.appendChild(li(`${fmtTime(n.at)}: ${n.message}`));
}

refresh().catch((err) => { if (err.status === 401) location.href = "/"; else alert(err.message); });

$("logout-btn").addEventListener("click", async () => { await api("/session/logout", { method: "POST" }); location.href = "/"; });
$("logout-all-btn").addEventListener("click", async () => { await api("/session/logout-all", { method: "POST" }); location.href = "/"; });

$("passkey-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  Friction.start("passkey_enrol", "passkey");
  Friction.step("click:add-passkey");
  setError("passkey-error", null);
  try {
    const { challenge_id, options } = await api("/auth/webauthn/register/options", { method: "POST" });
    const credential = await createPasskey(options);
    await api("/auth/webauthn/register/verify", { method: "POST", body: { challenge_id, credential, name: $("passkey-name").value } });
    Friction.end("added");
    refresh();
  } catch (err) { Friction.error(err.name || err.status || "passkey"); setError("passkey-error", err); }
});

$("totp-start-btn").addEventListener("click", async () => {
  Friction.start("totp_enrol", "password+totp");
  Friction.step("click:totp-start");
  const r = await api("/auth/totp/enroll/start", { method: "POST" });
  $("totp-qr").src = `data:image/png;base64,${r.qr_png_base64}`;
  $("totp-uri").textContent = r.otpauth_uri;
  show("totp-form"); show("totp-start-btn", false);
});

$("totp-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  Friction.step("click:totp-confirm");
  setError("totp-error", null);
  try {
    await api("/auth/totp/enroll/confirm", { method: "POST", body: { code: $("totp-code").value.trim() } });
    Friction.end("active");
    show("totp-form", false); $("totp-code").value = "";
    refresh();
  } catch (err) { Friction.error(err.status || "totp"); setError("totp-error", err); }
});

$("totp-remove-btn").addEventListener("click", async () => { await api("/auth/credentials/totp", { method: "DELETE" }); refresh(); });

$("password-remove-btn").addEventListener("click", async () => {
  setError("password-error", null);
  try { await api("/auth/credentials/password", { method: "DELETE" }); refresh(); } catch (err) { setError("password-error", err); }
});

$("codes-btn").addEventListener("click", async () => {
  const { codes } = await api("/recovery/codes", { method: "POST" });
  const cl = $("codes-list"); cl.innerHTML = "";
  for (const c of codes) { const el = document.createElement("li"); el.innerHTML = `<code>${c}</code>`; cl.appendChild(el); }
  show("codes-box");
  refresh();
});

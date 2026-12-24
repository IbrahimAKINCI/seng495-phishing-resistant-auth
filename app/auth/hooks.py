"""Places where other modules can react to Module A events, without Module A importing
them (Issue #46).

Module B's fatigue detection (app/sessions/fatigue.py) adds itself here, so a correct
password that ends in a TOTP prompt is recorded whichever route was used: Module B's
/session/login/password or Module A's own /auth/login/password."""

# fn(db, pending_id, ip): a correct password ended in a TOTP prompt
on_totp_prompt: list = []
# fn(db, pending_id): that prompt was finished with the right code
on_totp_complete: list = []

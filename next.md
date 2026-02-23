Future Steps (Features to Add)
Priority	Feature
High	Auto-lock on inactivity — after(N_minutes, self.lock_vault) reset on user interaction
High	Proper pytest test suite — Rewrite test.py as a class TestVault(unittest.TestCase) or proper pytest fixtures with tmp_path
High	PasswordManager tests — No tests exist for add/get/update/delete operations
Medium	URL validation — Validate URL format before saving
Medium	Duplicate detection — Warn on add if a record with the same title/username already exists
Medium	Password breach check — Integrate with HaveIBeenPwned API (k-anonymity model, offline-safe)
Medium	requirements.txt / pyproject.toml — No dependency file exists; makes setup difficult
Low	Configurable vault directory — Currently hardcoded to vaults relative to the script
Low	Password history — Track previous passwords to prevent reuse on change_master_password
Low	Export to CSV/JSON (decrypted, user-initiated) — Already partially in the UI but could support more formats



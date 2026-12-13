"""The rules added in December 2026: each one fires on the mistake and stays
quiet on the safe version beside it.

Fake secrets are assembled at runtime, as in test_scanner.py, so that no
secret-shaped literal exists in the repository.
"""

import base64
import json
import unittest

from vibecheck.checks.security.urlscan import Response, scan_url
from vibecheck.scanner import scan_files


def ids(result):
    return [f.rule_id for f in result.findings]


def one(path, text):
    return scan_files([(path, text)])


def by_rule(result, rule_id):
    return [f for f in result.findings if f.rule_id == rule_id]


class NewSecretsTest(unittest.TestCase):
    def test_ai_provider_keys(self):
        keys = [
            "sk-" + "or-v1-" + "0a1b2c3d" * 8,
            "hf" + "_" + "AbCdEfGhIjKlMnOpQrStUvWxYz01234567",
            "gsk" + "_" + "A1b2C3d4" * 7,
            "r8" + "_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S",
        ]
        for key in keys:
            result = one("server/llm.ts", f'const k = "{key}";')
            self.assertIn("ai-provider-api-key", ids(result), key[:6])
            self.assertNotIn(key, result.findings[0].excerpt)

    def test_openrouter_key_is_not_also_called_openai(self):
        key = "sk-" + "or-v1-" + "0a1b2c3d" * 8
        self.assertNotIn("openai-api-key", ids(one("a.py", f'k = "{key}"')))

    def test_sendgrid_and_twilio(self):
        sendgrid = "SG" + "." + "A" * 22 + "." + "b" * 43
        twilio = "SK" + "0123456789abcdef" * 2
        self.assertIn("email-sms-api-key", ids(one("mail.js", f'const s = "{sendgrid}";')))
        self.assertIn("email-sms-api-key", ids(one("sms.py", f'k = "{twilio}"')))

    def test_gitlab_and_npm_tokens(self):
        self.assertIn("package-registry-token", ids(one("ci.sh", "TOKEN=" + "glpat" + "-" + "aB3dE5gH7jK9mN1pQ3sT")))
        self.assertIn("package-registry-token", ids(one(".npmrc", "//registry.npmjs.org/:_authToken=" + "npm_" + "a1B2" * 9)))

    def test_chat_webhooks(self):
        slack = "https://hooks.slack.com/services/" + "T0123ABC/B0456DEF/" + "aBcD1234" * 3
        discord = "https://discord.com/api/webhooks/" + "123456789012345678/" + "AbC-dEf_123" * 7
        self.assertIn("chat-webhook-url", ids(one("notify.js", f'fetch("{slack}")')))
        self.assertIn("chat-webhook-url", ids(one("notify.py", f'URL = "{discord}"')))

    def test_database_uris(self):
        for uri in ("redis://default:" + "s3cr3tP4ss" + "@cache.internal:6379",
                    "mysql://app:" + "Hunter-2-real" + "@db.internal.net/app"):
            self.assertIn("database-uri-credentials", ids(one("db.ts", f'const u = "{uri}";')))

    def test_database_uri_placeholders_are_ignored(self):
        self.assertNotIn("database-uri-credentials", ids(one("db.ts", 'const u = "redis://user:password@localhost";')))


class FirebaseAndSupabaseTest(unittest.TestCase):
    def test_firestore_open_write(self):
        rules = "match /{document=**} {\n  allow read, write: if true;\n}\n"
        self.assertIn("firebase-rules-open", ids(one("firestore.rules", rules)))

    def test_firestore_test_mode(self):
        rules = "allow read, write: if request.time < timestamp.date(2026, 1, 1);\n"
        self.assertIn("firebase-rules-open", ids(one("firestore.rules", rules)))

    def test_realtime_database_open_write(self):
        self.assertIn("firebase-rules-open", ids(one("database.rules.json", '{"rules": {".write": true}}')))

    def test_public_read_only_is_fine(self):
        rules = "allow read: if true;\nallow write: if request.auth != null;\n"
        self.assertNotIn("firebase-rules-open", ids(one("firestore.rules", rules)))

    def test_rls_disabled(self):
        sql = "alter table profiles disable row level security;\n"
        self.assertIn("supabase-rls-disabled", ids(one("supabase/migrations/1_x.sql", sql)))

    def test_open_write_policy_across_lines(self):
        sql = (
            "create policy \"anyone\"\n  on public.notes\n  for insert\n"
            "  to anon\n  with check (true);\n"
        )
        found = by_rule(one("supabase/migrations/2_p.sql", sql), "supabase-policy-open-write")
        self.assertEqual([f.line for f in found], [1])

    def test_public_read_policy_and_service_role_are_fine(self):
        sql = (
            "create policy read_all on posts for select using (true);\n"
            "create policy svc on posts for all to service_role using (true);\n"
        )
        self.assertNotIn("supabase-policy-open-write", ids(one("supabase/migrations/3.sql", sql)))

    def test_table_without_rls_across_migrations(self):
        files = [
            ("supabase/migrations/1_tables.sql",
             "create table public.profiles (id uuid);\ncreate table notes (id int);\n"
             "create table private.audit (id int);\n"),
            ("supabase/migrations/2_rls.sql", "alter table public.profiles enable row level security;\n"),
        ]
        found = by_rule(scan_files(files), "supabase-table-without-rls")
        self.assertEqual([(f.path, f.line) for f in found], [("supabase/migrations/1_tables.sql", 2)])

    def test_plain_postgres_migrations_are_not_supabase(self):
        files = [("migrations/001.sql", "create table notes (id int);\n")]
        self.assertNotIn("supabase-table-without-rls", ids(scan_files(files)))

    def test_commented_out_table_is_ignored(self):
        files = [("supabase/migrations/1.sql", "-- create table old_things (id int);\n")]
        self.assertNotIn("supabase-table-without-rls", ids(scan_files(files)))


class StripeWebhookTest(unittest.TestCase):
    HANDLER = (
        "import Stripe from 'stripe';\n"
        "export async function POST(req) {\n"
        "  const event = await req.json();\n"
        "  if (event.type === 'checkout.session.completed') { await markPaid(event); }\n"
        "}\n"
    )

    def test_unverified_handler(self):
        found = by_rule(one("app/api/stripe/route.ts", self.HANDLER), "stripe-webhook-unverified")
        self.assertEqual([f.line for f in found], [4])

    def test_verified_handler(self):
        verified = self.HANDLER.replace(
            "const event = await req.json();",
            "const event = stripe.webhooks.constructEvent(await req.text(), sig, secret);",
        )
        self.assertNotIn("stripe-webhook-unverified", ids(one("app/api/stripe/route.ts", verified)))

    def test_frontend_mention_is_not_a_handler(self):
        self.assertNotIn("stripe-webhook-unverified", ids(one("src/components/Billing.tsx", self.HANDLER)))

    def test_inline_ignore(self):
        ignored = self.HANDLER.replace(
            "  if (event.type", "  // vibecheck-ignore-next-line: stripe-webhook-unverified\n  if (event.type"
        )
        self.assertNotIn("stripe-webhook-unverified", ids(one("app/api/stripe/route.ts", ignored)))


class GitHubActionsTest(unittest.TestCase):
    def test_pr_target_checkout_of_head(self):
        wf = (
            "on: pull_request_target\njobs:\n  t:\n    steps:\n"
            "      - uses: actions/checkout@v4\n        with:\n"
            "          ref: ${{ github.event.pull_request.head.sha }}\n"
        )
        found = by_rule(one(".github/workflows/t.yml", wf), "gha-pr-target-checkout")
        self.assertEqual([f.line for f in found], [7])

    def test_plain_pull_request_is_fine(self):
        wf = "on: pull_request\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n"
        self.assertNotIn("gha-pr-target-checkout", ids(one(".github/workflows/t.yml", wf)))

    def test_script_injection_in_run_block(self):
        wf = (
            "on: issues\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - run: |\n          echo \"New issue\"\n"
            "          echo \"${{ github.event.issue.title }}\"\n"
            "      - name: ok\n        if: contains(github.event.issue.title, 'bug')\n"
            "        env:\n          TITLE: ${{ github.event.issue.title }}\n"
            "        run: echo \"$TITLE\"\n"
        )
        found = by_rule(one(".github/workflows/t.yml", wf), "gha-script-injection")
        self.assertEqual([f.line for f in found], [8])

    def test_inline_run(self):
        wf = "jobs:\n  t:\n    steps:\n      - run: echo ${{ github.event.pull_request.title }}\n"
        self.assertIn("gha-script-injection", ids(one(".github/workflows/t.yaml", wf)))

    def test_not_a_workflow(self):
        text = "run: echo ${{ github.event.issue.title }}\n"
        self.assertNotIn("gha-script-injection", ids(one("docs/example.yml", text)))


class InjectionAndConfigTest(unittest.TestCase):
    CASES = [
        ("unsafe-deserialization", "api.py", "data = pickle.loads(request.data)",
         "data = json.loads(request.data)"),
        ("unsafe-deserialization", "cfg.py", "cfg = yaml.load(open(p))",
         "cfg = yaml.load(open(p), Loader=yaml.SafeLoader)"),
        ("jwt-verification-disabled", "auth.py", 'jwt.decode(t, options={"verify_signature": False})',
         'jwt.decode(t, key, algorithms=["HS256"])'),
        ("jwt-verification-disabled", "auth.js", "jwt.verify(t, k, { algorithms: ['none'] })",
         "jwt.verify(t, k, { algorithms: ['HS256'] })"),
        ("ssrf-user-url", "proxy.js", "const r = await fetch(req.query.url);",
         "const r = await fetch(API_URL);"),
        ("ssrf-user-url", "proxy.py", "r = requests.get(request.args['url'])",
         "r = requests.get(SETTINGS_URL)"),
        ("open-redirect", "login.js", "res.redirect(req.query.next);", "res.redirect('/dashboard');"),
        ("open-redirect", "views.py", "return redirect(request.args.get('next'))", "return redirect(url_for('home'))"),
        ("nosql-injection", "users.js", "const u = await User.findOne(req.body);",
         "const u = await User.findOne({ email: String(req.body.email) });"),
        ("path-traversal", "files.js", "res.sendFile(path.join(__dirname, req.params.name));",
         "res.sendFile(path.join(__dirname, 'index.html'));"),
        ("insecure-random-secret", "reset.js", "const token = Math.random().toString(36).slice(2);",
         "const token = crypto.randomUUID();"),
        ("insecure-random-secret", "otp.py", "otp = ''.join(random.choices(string.digits, k=6))",
         "otp = ''.join(secrets.choice(string.digits) for _ in range(6))"),
        ("weak-password-hash", "auth.py", "h = hashlib.md5(password.encode()).hexdigest()",
         "h = bcrypt.hashpw(password.encode(), bcrypt.gensalt())"),
        ("weak-password-hash", "auth.js", "crypto.createHash('sha1').update(password)",
         "crypto.createHash('sha256').update(fileBytes)"),
        ("cookie-flags-weakened", "server.js", "res.cookie('sid', id, { httpOnly: false })",
         "res.cookie('sid', id, { httpOnly: true, secure: true })"),
        ("cookie-flags-weakened", "settings.py", "SESSION_COOKIE_SECURE = False", "SESSION_COOKIE_SECURE = True"),
    ]

    def test_each_rule_fires_and_its_safe_twin_does_not(self):
        for rule_id, path, bad, good in self.CASES:
            with self.subTest(rule=rule_id, path=path):
                self.assertIn(rule_id, ids(one(path, bad + "\n")))
                self.assertNotIn(rule_id, ids(one(path, good + "\n")))

    def test_findings_in_tests_are_info(self):
        result = one("tests/test_auth.py", "h = hashlib.md5(password.encode())\n")
        self.assertEqual([f.severity for f in by_rule(result, "weak-password-hash")], ["info"])


def _fake_site(pages):
    def fetch(url):
        for path, (status, body, ctype) in pages.items():
            if url.endswith(path):
                return Response(status=status, headers={"content-type": ctype}, text=body, url=url)
        return Response(status=404, headers={"content-type": "text/plain"}, text="not found", url=url)
    return fetch


SAFE_HEADERS_HOME = '<html><head><script type="module" src="/assets/index-abc.js"></script></head></html>'


class LiveSiteTest(unittest.TestCase):
    def test_secret_in_bundle(self):
        key = "sk-" + "ant-" + "api03-" + "a1b2c3d4" * 5
        site = _fake_site({
            "/": (200, SAFE_HEADERS_HOME, "text/html"),
            "/assets/index-abc.js": (200, f'var a="{key}";fetch("https://api.anthropic.com")', "text/javascript"),
        })
        found = by_rule(scan_url("https://app.example", site), "secret-in-live-bundle")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].path, "/assets/index-abc.js")
        self.assertIn("Anthropic", found[0].excerpt)
        self.assertNotIn(key, found[0].excerpt)
        self.assertIn("/assets/index-abc.js", found[0].fix_prompt)

    def test_service_role_jwt_in_inline_script(self):
        def b64u(obj):
            return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()
        jwt = b64u({"alg": "HS256"}) + "." + b64u({"role": "service_role", "iss": "supabase"}) + "." + "s1Gn" * 6
        home = f'<html><script>window.SB="{jwt}"</script></html>'
        found = by_rule(scan_url("https://app.example", _fake_site({"/": (200, home, "text/html")})),
                        "secret-in-live-bundle")
        self.assertEqual(len(found), 1)

    def test_public_keys_in_bundle_are_fine(self):
        def b64u(obj):
            return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()
        anon = b64u({"alg": "HS256"}) + "." + b64u({"role": "anon", "iss": "supabase"}) + "." + "s1Gn" * 6
        firebase = "AIza" + "Sy" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"
        site = _fake_site({
            "/": (200, SAFE_HEADERS_HOME, "text/html"),
            "/assets/index-abc.js": (200, f'var c={{apiKey:"{firebase}",anon:"{anon}"}}', "text/javascript"),
        })
        self.assertNotIn("secret-in-live-bundle", ids(scan_url("https://app.example", site)))

    def test_other_origin_scripts_are_not_fetched(self):
        seen = []
        home = '<html><script src="https://cdn.other.example/lib.js"></script></html>'

        def fetch(url):
            seen.append(url)
            return Response(status=200 if url.endswith("/") else 404,
                            headers={"content-type": "text/html"}, text=home, url=url)
        scan_url("https://app.example", fetch)
        # (The source-map check may ask for lib.js.map; the bundle scan must
        # never download another site's script.)
        self.assertFalse([u for u in seen if u.endswith("cdn.other.example/lib.js")])

    def test_database_dump_and_env_variants(self):
        site = _fake_site({
            "/": (200, "<html></html>", "text/html"),
            "/dump.sql": (200, "CREATE TABLE users (id int);\nINSERT INTO users VALUES (1);", "application/sql"),
            "/.env.production": (200, "DATABASE_URL=postgres://x\n", "text/plain"),
        })
        found = ids(scan_url("https://app.example", site))
        self.assertIn("exposed-database-dump", found)
        self.assertIn("exposed-env-file", found)

    def test_spa_fallback_is_not_a_dump(self):
        site = _fake_site({"/": (200, "<html>app</html>", "text/html"),
                           "/backup.sql": (200, "<html>app</html>", "text/html")})
        self.assertNotIn("exposed-database-dump", ids(scan_url("https://app.example", site)))


if __name__ == "__main__":
    unittest.main()


class FalseAlarmsFoundOnRealReposTest(unittest.TestCase):
    """Each of these fired on a real repository before the rule was narrowed."""

    def test_a_workflow_that_only_mentions_refs_pull(self):
        wf = (
            "on:\n  pull_request_target:\njobs:\n  t:\n    steps:\n"
            "      - run: |\n          echo \"refused pull_request refs/pull/1/merge\"\n"
        )
        self.assertNotIn("gha-pr-target-checkout", ids(one(".github/workflows/kits.yml", wf)))

    def test_git_checkout_of_the_pr_head(self):
        wf = (
            "on: pull_request_target\njobs:\n  t:\n    steps:\n"
            "      - run: git fetch origin refs/pull/${{ github.event.number }}/head && git checkout FETCH_HEAD\n"
        )
        self.assertIn("gha-pr-target-checkout", ids(one(".github/workflows/t.yml", wf)))

    def test_a_seeded_random_generator_object(self):
        self.assertNotIn("insecure-random-secret", ids(one("engine.py", "c = jptokens.pick(p, random.Random(0))\n")))

    def test_loading_your_own_pickle_file(self):
        self.assertNotIn("unsafe-deserialization", ids(one("app.py", "store = pickle.load(f)\n")))

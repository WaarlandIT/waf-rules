import unittest

from agent.config import ConfigError, load


class TestConfig(unittest.TestCase):
    def test_defaults_are_usable(self):
        cfg = load({})
        self.assertEqual(cfg.window_hours, 6.0)
        self.assertEqual(cfg.max_rules, 25)
        self.assertEqual(cfg.interval_hours, 6.0)
        self.assertFalse(cfg.llm_enabled)
        self.assertFalse(cfg.validate_with_modsec)

    def test_llm_url_requires_model(self):
        with self.assertRaises(ConfigError) as cm:
            load({"LLM_URL": "http://llm:8080/v1"})
        self.assertIn("LLM_MODEL", str(cm.exception))

    def test_bad_number_is_refused(self):
        for key in ("WINDOW_HOURS", "LLM_TIMEOUT"):
            with self.assertRaises(ConfigError) as cm:
                load({key: "abc"})
            self.assertIn(key, str(cm.exception))

    def test_zero_or_negative_is_refused(self):
        for key in ("WINDOW_HOURS", "MAX_RULES", "INTERVAL_HOURS"):
            with self.assertRaises(ConfigError):
                load({key: "0"})
            with self.assertRaises(ConfigError):
                load({key: "-3"})

    def test_max_rules_must_be_whole(self):
        with self.assertRaises(ConfigError) as cm:
            load({"MAX_RULES": "2.5"})
        self.assertIn("MAX_RULES", str(cm.exception))

    def test_bool_values(self):
        self.assertTrue(load({"VALIDATE_WITH_MODSEC": "1"}).validate_with_modsec)
        self.assertFalse(load({"VALIDATE_WITH_MODSEC": "0"}).validate_with_modsec)
        with self.assertRaises(ConfigError):
            load({"VALIDATE_WITH_MODSEC": "maybe"})

    def test_secrets_never_reach_repr(self):
        cfg = load({"REPO_TOKEN": "supersecretvalue", "LLM_API_KEY": "llmsecret", "NVD_API_KEY": "nvdsecret"})
        text = repr(cfg)
        for secret in ("supersecretvalue", "llmsecret", "nvdsecret"):
            self.assertNotIn(secret, text)

    def test_credentials_in_repo_url_are_refused(self):
        with self.assertRaises(ConfigError) as cm:
            load({"REPO_URL": "https://oauth2:token@gitlab.example.com/g/r.git"})
        self.assertIn("REPO_TOKEN", str(cm.exception))

    def test_commit_identity_defaults(self):
        cfg = load({})
        self.assertEqual(cfg.repo_commit_name, "rule-agent")
        self.assertIn("@", cfg.repo_commit_email)


if __name__ == "__main__":
    unittest.main()

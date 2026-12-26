import json
import os
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import yaml

import storage
from config_builder import build_yaml


class StorageMigrationTest(unittest.TestCase):
    def test_legacy_publication_is_migrated_once_and_v1_publish_updates_rule_type(self):
        with tempfile.TemporaryDirectory() as tmpdir, patch.dict(os.environ, {"APP_DB_PATH": os.path.join(tmpdir, "app.db")}):
            storage.init_db()
            user_id = storage.create_user("legacy-user", "test-only-1234")["id"]
            proxy = {"name": "node", "type": "trojan", "server": "example.test", "port": 443, "password": "fixture"}
            raw = build_yaml({
                "proxies": [proxy],
                "proxy-groups": [{"name": "Proxy", "type": "select", "proxies": ["node"]}],
                "rules": ["DOMAIN-KEYWORD,match,Proxy"],
            })
            storage.save_user_config(user_id, [proxy], {}, [], {}, "none", raw, validation_status="passed")
            storage.save_user_draft(user_id, [], {}, [], {}, "dustinwin规则")
            with storage._db() as conn:
                # 模拟旧版只存一份规则来源，草稿已经覆盖了发布时的来源。
                conn.execute("ALTER TABLE subscription_configs DROP COLUMN published_rule_type")
            for _ in range(2):
                storage.init_db()
                saved = storage.get_user_config(user_id)
                self.assertEqual("none", saved["published_rule_type"])
                self.assertEqual("dustinwin规则", saved["selected_rule_type"])
                self.assertEqual(raw, saved["final_yaml"])
            storage.save_user_config(user_id, [], {}, [], {}, "dustinwin规则", "rules: [\"MATCH,Proxy\"]")
            storage.save_user_draft(user_id, [], {}, [], {}, "none")
            self.assertEqual("dustinwin规则", storage.get_user_config(user_id)["published_rule_type"])

    def test_draft_storage_keeps_published_yaml_and_import_sources_separate(self):
        """保存草稿不能提前覆盖线上订阅，来源标签需要随草稿持久化。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "app.db")
            previous_db_path = os.environ.get("APP_DB_PATH")
            os.environ["APP_DB_PATH"] = db_path
            try:
                storage.init_db()
                conn = sqlite3.connect(db_path)
                try:
                    conn.execute(
                        """
                        INSERT INTO users
                            (id, username, password_hash, is_admin, is_enabled, created_at, updated_at)
                        VALUES (1, 'draft-user', 'hash', 0, 1, 'now', 'now')
                        """
                    )
                    conn.execute(
                        """
                        INSERT INTO subscription_configs
                            (user_id, token, final_yaml, created_at, updated_at)
                        VALUES (1, 'token', 'published: true', 'now', 'now')
                        """
                    )
                finally:
                    conn.commit()
                    conn.close()

                proxies = [
                    {
                        "name": "node-1",
                        "type": "ss",
                        "server": "127.0.0.1",
                        "port": 8388,
                        "cipher": "aes-128-gcm",
                        "password": "password",
                        "_source_id": "source-1",
                        "_source_name": "YAML 导入",
                    }
                ]
                import_sources = [
                    {
                        "id": "source-1",
                        "name": "YAML 导入",
                        "type": "yaml",
                        "node_count": 1,
                    }
                ]
                storage.save_user_draft(
                    1,
                    proxies,
                    {},
                    [],
                    {},
                    "dustinwin规则",
                    import_sources=import_sources,
                    validation_status="passed",
                    validation_message="draft ok",
                )

                saved = storage.get_user_config(1)
                self.assertEqual("published: true", saved["final_yaml"])
                self.assertEqual(import_sources, saved["import_sources"])
                self.assertEqual("passed", saved["draft_validation_status"])
                self.assertEqual("YAML 导入", saved["proxies"][0]["_source_name"])
            finally:
                if previous_db_path is None:
                    os.environ.pop("APP_DB_PATH", None)
                else:
                    os.environ["APP_DB_PATH"] = previous_db_path

    def test_init_db_migrates_blank_legacy_rule_type_to_dustinwin(self):
        """未生成过配置的旧空白账号应迁移到 DustinWin 默认规则源。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "app.db")
            previous_db_path = os.environ.get("APP_DB_PATH")
            os.environ["APP_DB_PATH"] = db_path
            try:
                storage.init_db()
                conn = sqlite3.connect(db_path)
                try:
                    conn.execute(
                        """
                        INSERT INTO users (id, username, password_hash, is_admin, is_enabled, created_at, updated_at)
                        VALUES (1, 'legacy', 'hash', 0, 1, 'now', 'now')
                        """
                    )
                    conn.execute(
                        """
                        INSERT INTO subscription_configs
                            (user_id, token, selected_rule_type, final_yaml, custom_rules_json, custom_rule_providers_json, created_at, updated_at)
                        VALUES (1, 'token', '自定义规则', '', '[]', '{}', 'now', 'now')
                        """
                    )
                finally:
                    conn.commit()
                    conn.close()

                storage.init_db()

                self.assertEqual("dustinwin规则", storage.get_user_config(1)["selected_rule_type"])
            finally:
                if previous_db_path is None:
                    os.environ.pop("APP_DB_PATH", None)
                else:
                    os.environ["APP_DB_PATH"] = previous_db_path

    def test_init_db_persistently_migrates_legacy_fingerprint_fields(self):
        """服务启动时必须把历史数据库里的错误 fingerprint 永久写回干净值。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "app.db")
            previous_db_path = os.environ.get("APP_DB_PATH")
            os.environ["APP_DB_PATH"] = db_path
            try:
                storage.init_db()
                dirty_proxies = [
                    {
                        "name": "hy2",
                        "type": "hysteria2",
                        "server": "example.com",
                        "port": 443,
                        "password": "secret",
                        "fingerprint": "chrome",
                    }
                ]
                dirty_yaml = build_yaml(
                    {
                        "proxies": dirty_proxies,
                        "proxy-groups": [
                            {"name": "Proxy", "type": "select", "proxies": ["hy2"]},
                        ],
                        "rules": ["MATCH,Proxy"],
                    }
                )

                conn = sqlite3.connect(db_path)
                try:
                    conn.execute(
                        """
                        INSERT INTO users (id, username, password_hash, is_admin, is_enabled, created_at, updated_at)
                        VALUES (1, 'legacy', 'hash', 0, 1, 'now', 'now')
                        """
                    )
                    conn.execute(
                        """
                        INSERT INTO subscription_configs (user_id, token, proxies_json, final_yaml, created_at, updated_at)
                        VALUES (1, 'token', ?, ?, 'now', 'now')
                        """,
                        (json.dumps(dirty_proxies, ensure_ascii=False), dirty_yaml),
                    )
                finally:
                    conn.commit()
                    conn.close()

                storage.init_db()

                conn = sqlite3.connect(db_path)
                try:
                    row = conn.execute(
                        "SELECT proxies_json, final_yaml FROM subscription_configs WHERE user_id = 1"
                    ).fetchone()
                finally:
                    conn.close()

                migrated_proxies = json.loads(row[0])
                migrated_yaml = yaml.safe_load(row[1])
                self.assertNotIn("fingerprint", migrated_proxies[0])
                self.assertEqual("chrome", migrated_proxies[0]["client-fingerprint"])
                self.assertNotIn("fingerprint", migrated_yaml["proxies"][0])
                self.assertEqual("chrome", migrated_yaml["proxies"][0]["client-fingerprint"])
            finally:
                if previous_db_path is None:
                    os.environ.pop("APP_DB_PATH", None)
                else:
                    os.environ["APP_DB_PATH"] = previous_db_path


if __name__ == "__main__":
    unittest.main()

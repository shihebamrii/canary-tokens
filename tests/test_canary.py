import unittest
import os
import json
import sqlite3
from unittest.mock import patch, MagicMock

# Set up test database path before imports
TEST_DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_canary.db")
os.environ["CANARY_DB_PATH"] = TEST_DB_PATH

import db
from server import app

class TestCanaryTokens(unittest.TestCase):
    
    def setUp(self):
        # Initialize database and wipe tables
        db.init_db()
        self.conn = db.get_db_connection()
        cursor = self.conn.cursor()
        cursor.execute("DELETE FROM hits")
        cursor.execute("DELETE FROM tokens")
        self.conn.commit()
        
        # Flask test client
        self.client = app.test_client()

    def tearDown(self):
        self.conn.close()
        # Remove database file
        if os.path.exists(TEST_DB_PATH):
            try:
                os.remove(TEST_DB_PATH)
            except PermissionError:
                pass

    def test_database_initialization(self):
        cursor = self.conn.cursor()
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = [row[0] for row in cursor.fetchall()]
        self.assertIn("tokens", tables)
        self.assertIn("hits", tables)

    def test_token_creation_and_retrieval(self):
        # Create token
        res = db.create_token("token123", "Excel File Canary", "http", "http://webhook.org", {"url": "http://127.0.0.1/t/token123"})
        self.assertTrue(res)
        
        # Get token
        token = db.get_token("token123")
        self.assertIsNotNone(token)
        self.assertEqual(token["name"], "Excel File Canary")
        self.assertEqual(token["type"], "http")
        self.assertEqual(token["webhook_url"], "http://webhook.org")
        
        # Verify JSON parsing of payload_data
        payload = json.loads(token["payload_data"])
        self.assertEqual(payload["url"], "http://127.0.0.1/t/token123")

    @patch("server.send_alert_webhook")
    def test_http_tracking_pixel_trigger(self, mock_webhook):
        # Create HTTP token
        db.create_token("http-test", "Secret Links Doc", "http", "http://slack-hook", {"tracking_url": "http://127.0.0.1/t/http-test"})
        
        # Hit trigger endpoint
        response = self.client.get("/t/http-test", headers={"User-Agent": "AttackerBrowser"})
        
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "image/gif")
        
        # Verify hit logged in DB
        cursor = self.conn.cursor()
        cursor.execute("SELECT * FROM hits WHERE token_id = ?", ("http-test",))
        hit = cursor.fetchone()
        self.assertIsNotNone(hit)
        self.assertEqual(hit["user_agent"], "AttackerBrowser")
        
        # Verify webhook was called
        mock_webhook.assert_called_once()

    @patch("server.send_alert_webhook")
    def test_aws_sts_credentials_trigger(self, mock_webhook):
        # Create AWS token
        db.create_token("aws-test", "Decoy Desktop Creds", "aws", "http://slack-hook", {"aws_access_key_id": "AKIA123"})
        
        # Trigger AWS STS endpoint
        response = self.client.post("/sts/aws-test", headers={"User-Agent": "AWS-CLI/2.0"})
        
        self.assertEqual(response.status_code, 403)
        self.assertIn("SignatureDoesNotMatch", response.data.decode())
        
        # Verify hit logged
        cursor = self.conn.cursor()
        cursor.execute("SELECT * FROM hits WHERE token_id = ?", ("aws-test",))
        hit = cursor.fetchone()
        self.assertIsNotNone(hit)
        self.assertEqual(hit["user_agent"], "AWS-CLI/2.0")
        
        # Verify webhook called
        mock_webhook.assert_called_once()

if __name__ == "__main__":
    unittest.main()

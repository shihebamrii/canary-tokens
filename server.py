import os
import sys
import secrets
import requests
from flask import Flask, request, jsonify, render_template, Response
# Fix relative import issue when running as module or direct script
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from db import (
    init_db, create_token, get_token, get_all_tokens, 
    delete_token, log_hit, get_all_hits, get_stats
)

app = Flask(__name__, template_folder="templates")

# Port config: Default to 5001 so it does not conflict with distributed-honeypot on 5000
PORT = int(os.environ.get("CANARY_PORT", "5001"))

# Transparent 1x1 Pixel GIF bytes
GIF_BYTES = b'GIF89a\x01\x00\x01\x00\x80\x00\x00\xff\xff\xff\x00\x00\x00!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;'

def get_geoip_details(ip: str) -> dict:
    """Queries external API for IP geolocation. Safe fallback if offline."""
    # Exclude private/loopback IPs
    if ip in ("127.0.0.1", "localhost", "::1") or ip.startswith("192.168.") or ip.startswith("10."):
        return {"country": "Local Lab", "city": "Loopback", "isp": "Intranet"}
        
    try:
        response = requests.get(f"http://ip-api.com/json/{ip}", timeout=3)
        if response.status_code == 200:
            data = response.json()
            if data.get("status") == "success":
                return {
                    "country": data.get("country", "Unknown"),
                    "city": data.get("city", "Unknown"),
                    "isp": data.get("isp", "Unknown")
                }
    except Exception:
        pass
    return {"country": "Unknown", "city": "Unknown", "isp": "Unknown"}

def send_alert_webhook(webhook_url: str, token_name: str, token_type: str, ip: str, country: str, city: str, isp: str, user_agent: str):
    """Sends a markdown alert payload to user webhooks (Slack/Discord/Telegram)."""
    if not webhook_url:
        return
        
    # Standard Slack format payload
    payload = {
        "text": f"🚨 *Canary Token Triggered!* 🚨\n"
                f"*Token:* `{token_name}` ({token_type})\n"
                f"*Source IP:* `{ip}`\n"
                f"*Location:* {city}, {country}\n"
                f"*ISP:* `{isp}`\n"
                f"*Agent:* {user_agent}"
    }
    try:
        # Detect Discord or Slack webhook structure
        requests.post(webhook_url, json=payload, timeout=5)
    except Exception as e:
        print(f"[ERROR] Failed to dispatch webhook alert: {e}", file=sys.stderr)

# --- WEB UI ROUTES ---

@app.route('/')
def dashboard():
    return render_template("index.html")

# --- API CONTROL ENDPOINTS ---

@app.route('/api/tokens', methods=['GET'])
def list_tokens():
    tokens = get_all_tokens()
    return jsonify(tokens)

@app.route('/api/tokens', methods=['POST'])
def generate_token():
    data = request.get_json() or {}
    name = data.get("name")
    token_type = data.get("type", "http").lower()
    webhook_url = data.get("webhook_url", "").strip()
    
    if not name:
        return jsonify({"error": "Token name is required"}), 400
        
    # Generate unique 8-character token identifier
    token_id = secrets.token_hex(4)
    
    payload_data = {}
    if token_type == "aws":
        # Generate fake AWS Access Key ID and Secret Access Key
        aws_id = "AKIA" + "".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") for _ in range(16))
        aws_secret = secrets.token_urlsafe(30)[:40].replace("-", "+").replace("_", "/")
        payload_data = {
            "aws_access_key_id": aws_id,
            "aws_secret_access_key": aws_secret,
            "mock_sts_endpoint": f"{request.url_root}sts/{token_id}"
        }
    elif token_type == "http":
        payload_data = {
            "tracking_url": f"{request.url_root}t/{token_id}"
        }
    elif token_type == "docx":
        # Explains tracking pixel setup inside XML document properties
        payload_data = {
            "tracking_pixel": f"{request.url_root}t/{token_id}",
            "description": "Inject this tracking image URL into the document properties (word/_rels/settings.xml.rels) to track doc openings."
        }
        
    success = create_token(token_id, name, token_type, webhook_url, payload_data)
    if success:
        return jsonify({"status": "success", "token_id": token_id, "payload": payload_data}), 201
    return jsonify({"error": "Failed to generate token"}), 500

@app.route('/api/tokens/<token_id>', methods=['DELETE'])
def remove_token(token_id):
    if delete_token(token_id):
        return jsonify({"status": "success", "message": "Token deleted"})
    return jsonify({"error": "Token not found"}), 404

@app.route('/api/logs', methods=['GET'])
def list_logs():
    logs = get_all_hits(limit=50)
    return jsonify(logs)

@app.route('/api/stats', methods=['GET'])
def fetch_stats():
    stats = get_stats()
    return jsonify(stats)

# --- CANARY TRIGGER ENDPOINTS ---

@app.route('/t/<token_id>', methods=['GET'])
def trigger_http(token_id):
    """Canary hit route for HTTP links and tracking pixels."""
    token = get_token(token_id)
    if not token:
        # Silently return pixel even if token doesn't exist (hides canary nature)
        return Response(GIF_BYTES, mimetype="image/gif")
        
    # Get request IP
    ip = request.headers.get("X-Forwarded-For", request.remote_addr)
    if "," in ip:
        ip = ip.split(",")[0].strip()
        
    user_agent = request.headers.get("User-Agent", "Unknown")
    
    # Extract location details
    geo = get_geoip_details(ip)
    
    # Log to SQLite
    log_hit(
        token_id, ip, user_agent, 
        geo["country"], geo["city"], geo["isp"], 
        dict(request.headers)
    )
    
    # Notify User via Webhook (Slack/Telegram)
    if token.get("webhook_url"):
        send_alert_webhook(
            token["webhook_url"], token["name"], token["type"],
            ip, geo["country"], geo["city"], geo["isp"], user_agent
        )
        
    print(f"[CANARY TRIGGERED] Token: {token['name']} | IP: {ip} ({geo['city']}, {geo['country']})")
    
    # Return 1x1 transparent tracking pixel with caching disabled
    resp = Response(GIF_BYTES, mimetype="image/gif")
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    return resp

@app.route('/sts/<token_id>', methods=['POST', 'GET'])
def trigger_aws_sts(token_id):
    """Mock AWS Security Token Service (STS) endpoint to capture stolen credential checks."""
    token = get_token(token_id)
    if not token:
        return Response("<Error><Code>InvalidClientTokenId</Code><Message>The security token included in the request is invalid.</Message></Error>", status=403, mimetype="text/xml")
        
    ip = request.headers.get("X-Forwarded-For", request.remote_addr)
    if "," in ip:
        ip = ip.split(",")[0].strip()
        
    user_agent = request.headers.get("User-Agent", "Unknown")
    geo = get_geoip_details(ip)
    
    # Log trigger
    log_hit(
        token_id, ip, user_agent, 
        geo["country"], geo["city"], geo["isp"], 
        dict(request.headers)
    )
    
    # Webhook
    if token.get("webhook_url"):
        send_alert_webhook(
            token["webhook_url"], f"AWS Creds Check: {token['name']}", "AWS",
            ip, geo["country"], geo["city"], geo["isp"], user_agent
        )
        
    print(f"[AWS CREDENTIALS TRIPPED] Token: {token['name']} | IP: {ip} | UA: {user_agent}")
    
    # Return standard AWS STS invalid credentials signature XML
    aws_err_xml = """<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <Error>
    <Type>Sender</Type>
    <Code>SignatureDoesNotMatch</Code>
    <Message>The Request Signature we calculated does not match the signature you provided. Check your AWS Access Key and signing method.</Message>
  </Error>
  <RequestId>f6a7d0cb-mock-4672-91c2-9e96e95c1234</RequestId>
</ErrorResponse>"""
    return Response(aws_err_xml, status=403, mimetype="text/xml")

if __name__ == '__main__':
    # Initialize DB on startup
    init_db()
    
    print(f"[*] Canary Token Server running on http://localhost:{PORT}")
    app.run(host="0.0.0.0", port=PORT, debug=False)

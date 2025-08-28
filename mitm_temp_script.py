
import json
from mitmproxy import http
from datetime import datetime
import os

def request(flow: http.HTTPFlow):
    log_entry = {
        "timestamp": datetime.now().isoformat(),
        "type": "request",
        "url": flow.request.pretty_url,
        "method": flow.request.method,
        "headers": dict(flow.request.headers),
        "content": flow.request.get_text()
    }
    save_log(log_entry)

def response(flow: http.HTTPFlow):
    log_entry = {
        "timestamp": datetime.now().isoformat(),
        "type": "response",
        "status": flow.response.status_code,
        "headers": dict(flow.response.headers),
        "content": flow.response.get_text()
    }
    save_log(log_entry)

def save_log(entry):
    try:
        os.makedirs('logs', exist_ok=True)
        fname = f"logs/proxy_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(fname, "w") as f:
            json.dump(entry, f, indent=4)
    except:
        pass
